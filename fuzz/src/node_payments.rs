//! Node-wide payment accounting through real Node and Channel APIs.
//!
//! Three ready channels share payment identities. Only drafts are edited by the harness;
//! signer state changes through public APIs. The independent ledger tracks both commitment
//! views, conservative incoming/outgoing amounts, fulfillment and the excess balance.
//! Requires cfg(fuzzing): commitment signatures are dummy fixtures, invoice signatures are real.
use arbitrary::{Arbitrary, Unstructured};
use lightning_signer::bitcoin::bip32::DerivationPath;
use lightning_signer::bitcoin::hashes::{sha256, Hash};
use lightning_signer::bitcoin::secp256k1::{ecdsa::Signature, PublicKey, SecretKey};
use lightning_signer::bitcoin::{OutPoint, Txid};
use lightning_signer::channel::ChannelId;
use lightning_signer::invoice::InvoiceAttributes;
use lightning_signer::lightning::ln::chan_utils::build_commitment_secret;
use lightning_signer::lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning_signer::node::{Node, PaymentState, PaymentType};
use lightning_signer::policy::{MAX_CLOCK_SKEW, MIN_INVOICE_EXPIRY};
use lightning_signer::tx::tx::{CommitmentInfo2, HTLCInfo2};
use lightning_signer::util::clock::{Clock, ManualClock};
use lightning_signer::util::status::{Code, Status};
use lightning_signer::util::test_utils::{
    init_node_with_policy_and_clock, make_test_channel_setup, TEST_NODE_CONFIG, TEST_SEED,
};
use lightning_signer::util::velocity::{VelocityControlIntervalType, VelocityControlSpec};
use lightning_signer::util::INITIAL_COMMITMENT_NUMBER;
use std::sync::Arc;
use std::time::Duration;

use crate::channel::{is_expected_policy_status, make_policy, PolicyMode, RunOutcome};
use crate::encoding::push_variant;
use crate::payment_invoice;

const CHANNELS: usize = 3;
const PAYMENTS: usize = 16;
const MAX_INVOICES: usize = 4;
const MAX_HTLCS: usize = 8;
const START: u64 = 1_700_000_000;
const CHANNEL_VALUE: u64 = 3_000_000;
const INITIAL_HOLDER: u64 = 1_500_000;
const FEE: u64 = 10_000;
const FEE_ALLOWANCE_MSAT: u64 = 2_000_000;
const VELOCITY_LIMIT_MSAT: u64 = 80_000_000;
const CLTV_DELTA: u32 = 6;
const AMOUNTS_SAT: [u64; 7] = [0, 2_000, 10_000, 20_000, 22_000, 22_001, 40_000];
const CLTVS: [u32; 6] = [100, 105, 106, 107, 120, 140];
const TIME_STEPS: [u64; 10] = [0, 1, 59, 60, 61, 299, 300, 3600, 86_400, 90_000];
const VARIANTS: u64 = 11;

/// Byte fields select bounded fixture pools by modulo, so mutations retain useful structure.
/// kind: 0=keysend, 1=BOLT11, 2=BOLT12. Amounts select AMOUNTS_SAT; authorization
/// selectors additionally choose a 0, 1 or 999 msat remainder to exercise rounding.
/// For BOLT12 authorization/issuance, variant bit 7 omits the offer amount; the payer
/// selects the amount in the invoice request. Other variants advertise the same amount.
/// validity: 0=valid, 1=future, 2=expired, 3=exact minimum-expiry/skew boundary.
#[derive(Debug, Clone, PartialEq, Eq, Arbitrary)]
pub enum PaymentAction {
    Authorize {
        payment: u8,
        kind: u8,
        amount: u8,
        variant: u8,
        validity: u8,
    },
    Issue {
        payment: u8,
        bolt12: bool,
        amount: u8,
        variant: u8,
        validity: u8,
    },
    Query {
        payment: u8,
        matching: bool,
    },
    AddHtlc {
        channel: u8,
        payment: u8,
        offered: bool,
        amount: u8,
        cltv: u8,
    },
    Commit {
        channel: u8,
        holder: bool,
    },
    RemoveHtlc {
        channel: u8,
        index: u8,
        offered: bool,
        settle: bool,
    },
    Reveal {
        channel: u8,
        payment: u8,
    },
    AdvanceTime(u8),
    Heartbeat,
    /// Try a holder balance loss larger than all accumulated excess. Must reject atomically.
    BadBalance {
        channel: u8,
    },
    /// Revoke the previous holder commitment after a deferred holder validation.
    RevokeHolder {
        channel: u8,
    },
}

fn amount(index: u8) -> u64 {
    AMOUNTS_SAT[index as usize % AMOUNTS_SAT.len()]
}
fn authorization_amount(index: u8) -> u64 {
    amount(index) * 1000 + [0, 1, 999][index as usize / AMOUNTS_SAT.len() % 3]
}
fn pid(index: u8) -> usize {
    index as usize % PAYMENTS
}
fn cid(index: u8) -> usize {
    index as usize % CHANNELS
}
fn preimage(p: usize) -> [u8; 32] {
    [p as u8 + 1; 32]
}
fn hash(p: usize) -> PaymentHash {
    PaymentHash(sha256::Hash::hash(&preimage(p)).to_byte_array())
}

#[derive(Debug, Clone)]
struct Htlc {
    payment: usize,
    sat: u64,
    cltv: u32,
}

#[derive(Debug, Clone)]
struct View {
    holder_sat: u64,
    counterparty_sat: u64,
    offered: Vec<Htlc>,
    received: Vec<Htlc>,
}
impl View {
    fn initial() -> Self {
        Self {
            holder_sat: INITIAL_HOLDER,
            counterparty_sat: CHANNEL_VALUE - INITIAL_HOLDER,
            offered: vec![],
            received: vec![],
        }
    }
    fn sum(&self, p: usize, offered: bool) -> u64 {
        let htlcs = if offered { &self.offered } else { &self.received };
        htlcs.iter().filter(|h| h.payment == p).map(|h| h.sat).sum()
    }
    fn has(&self, p: usize) -> bool {
        self.offered.iter().chain(&self.received).any(|h| h.payment == p)
    }
    fn claimable(&self, model: &Model) -> u64 {
        // Outbound channels: the holder pays the on-chain fee, which is restored in the
        // virtual claimable balance. holder_sat is deliberately stored before fee deduction.
        self.holder_sat
            + self.offered.iter().filter(|h| !model.known(h.payment)).map(|h| h.sat).sum::<u64>()
            + self.received.iter().filter(|h| model.known(h.payment)).map(|h| h.sat).sum::<u64>()
    }
    fn info(&self, holder: bool) -> CommitmentInfo2 {
        let convert = |list: &[Htlc]| {
            list.iter()
                .map(|h| HTLCInfo2 {
                    value_sat: h.sat,
                    payment_hash: hash(h.payment),
                    cltv_expiry: h.cltv,
                })
                .collect()
        };
        CommitmentInfo2::new(
            !holder,
            if holder { self.counterparty_sat } else { self.holder_sat - FEE },
            if holder { self.holder_sat - FEE } else { self.counterparty_sat },
            convert(if holder { &self.offered } else { &self.received }),
            convert(if holder { &self.received } else { &self.offered }),
            2000,
        )
    }
}

struct Session {
    id: ChannelId,
    draft: View,
    holder: View,
    pending_holder: Option<View>,
    counterparty: View,
    hn: u64,
    cn: u64,
}
impl Session {
    fn secret(&self, num: u64) -> SecretKey {
        // Channel-specific, chaining secrets; hn/cn count upward while shachain counts down.
        let mut seed = [2; 32];
        seed[0] = self.id.inner()[0];
        SecretKey::from_slice(&build_commitment_secret(&seed, INITIAL_COMMITMENT_NUMBER - num))
            .unwrap()
    }
    fn point(&self, num: u64) -> PublicKey {
        PublicKey::from_secret_key(payment_invoice::secp(), &self.secret(num))
    }
    fn claimable(&self, model: &Model) -> u64 {
        self.holder.claimable(model).min(self.counterparty.claimable(model))
    }
}

#[derive(Debug, Clone)]
struct Authorization {
    invoice_hash: [u8; 32],
    amount_msat: u64,
    created: u64,
    expiry: u64,
    keysend: bool,
    payee: PublicKey,
}
#[derive(Debug, Clone)]
struct Issued {
    auth: Authorization,
    fulfilled: bool,
}
#[derive(Debug, Clone, Default)]
struct Tracked {
    incoming: [u64; CHANNELS],
    outgoing: [u64; CHANNELS],
    incoming_min: Option<u32>,
    outgoing_max: Option<u32>,
    preimage: Option<[u8; 32]>,
}
#[derive(Clone)]
struct Model {
    auth: [Option<Authorization>; PAYMENTS],
    issued: [Option<Issued>; PAYMENTS],
    payments: [Option<Tracked>; PAYMENTS],
    excess: u64,
    // A timestamped charge list, independent of VelocityControl's rolling bucket storage.
    charges: Vec<(u64, u64)>,
    velocity_epoch: u64,
}
impl Model {
    fn new() -> Self {
        Self {
            auth: std::array::from_fn(|_| None),
            issued: std::array::from_fn(|_| None),
            payments: std::array::from_fn(|_| None),
            excess: 0,
            charges: vec![],
            velocity_epoch: 0,
        }
    }
    fn known(&self, p: usize) -> bool {
        self.payments[p].as_ref().is_some_and(|v| v.preimage.is_some())
    }
    fn velocity_insert(&mut self, now: u64, amount_msat: u64) -> bool {
        self.velocity_epoch = now / 300 * 300;
        self.charges.retain(|(epoch, _)| self.velocity_epoch - epoch < 3600);
        if self.charges.iter().map(|(_, v)| v).sum::<u64>() + amount_msat > VELOCITY_LIMIT_MSAT {
            false
        } else {
            self.charges.push((self.velocity_epoch, amount_msat));
            true
        }
    }
}

/// Stateful payment harness with deterministic identities, time, invoices and channel keys.
pub struct NodePaymentsFuzz {
    node: Arc<Node>,
    clock: Arc<ManualClock>,
    sessions: Vec<Session>,
    model: Model,
}

impl NodePaymentsFuzz {
    pub fn new() -> Self {
        let mut policy = make_policy(PolicyMode::Enforcing);
        policy.enforce_balance = true;
        policy.max_invoices = MAX_INVOICES;
        policy.max_routing_fee_msat = FEE_ALLOWANCE_MSAT;
        policy.cltv_delta = CLTV_DELTA;
        policy.global_velocity_control = VelocityControlSpec {
            limit_msat: VELOCITY_LIMIT_MSAT,
            interval_type: VelocityControlIntervalType::Hourly,
        };
        let clock = Arc::new(ManualClock::new(Duration::from_secs(START)));
        let node =
            init_node_with_policy_and_clock(TEST_NODE_CONFIG, TEST_SEED[1], policy, clock.clone());
        let mut fuzz = Self { node, clock, sessions: vec![], model: Model::new() };
        for c in 0..CHANNELS {
            let (id, _) =
                fuzz.node.new_channel(c as u64 + 1, &[c as u8 + 1; 33], &fuzz.node).unwrap();
            let mut setup = make_test_channel_setup();
            setup.push_value_msat = (CHANNEL_VALUE - INITIAL_HOLDER) * 1000;
            setup.funding_outpoint =
                OutPoint { txid: Txid::from_byte_array([c as u8 + 3; 32]), vout: 0 };
            fuzz.node.setup_channel(id.clone(), None, setup, &DerivationPath::master()).unwrap();
            fuzz.sessions.push(Session {
                id,
                draft: View::initial(),
                holder: View::initial(),
                pending_holder: None,
                counterparty: View::initial(),
                hn: 0,
                cn: 0,
            });
            // Commitment zero is empty on each side. Initial virtual balances equal funding,
            // even though the actual commitment deducts a fee from the funder's output.
            fuzz.sign_counterparty(c, &View::initial()).expect("initial counterparty commitment");
            fuzz.validate_holder(c, &View::initial()).expect("initial holder commitment");
            fuzz.revoke_holder_raw(c).expect("initial holder revocation");
        }
        fuzz.check_model();
        fuzz
    }

    pub fn run_enforcing(&mut self, actions: Vec<PaymentAction>) -> RunOutcome {
        for (index, action) in actions.into_iter().enumerate() {
            #[cfg(feature = "debug")]
            eprintln!("payment action {index}: {action:?}");
            match self.apply(action.clone()) {
                Ok(false) => self.check_model(),
                Ok(true) => {
                    self.check_model();
                    return RunOutcome::ExpectedPolicyError;
                }
                Err(status) =>
                    return RunOutcome::Unexpected(Status::internal(format!(
                        "payment action {index} {action:?}: {status:?}"
                    ))),
            }
        }
        RunOutcome::Completed
    }

    fn apply(&mut self, action: PaymentAction) -> Result<bool, Status> {
        match action {
            PaymentAction::Authorize { payment, kind, amount: a, variant, validity } => {
                self.authorize(pid(payment), kind % 3, authorization_amount(a), variant, validity)?;
            }
            PaymentAction::Issue { payment, bolt12, amount: a, variant, validity } => {
                self.issue(pid(payment), bolt12, authorization_amount(a), variant, validity)?;
            }
            PaymentAction::Query { payment, matching } => self.query(pid(payment), matching)?,
            PaymentAction::AddHtlc { channel, payment, offered, amount: a, cltv } => {
                let view = &mut self.sessions[cid(channel)].draft;
                let sat = amount(a);
                let balance =
                    if offered { &mut view.holder_sat } else { &mut view.counterparty_sat };
                let list = if offered { &mut view.offered } else { &mut view.received };
                // Fixture limits, not signer rejections: preserve spendable non-dust outputs.
                if sat >= 2000 && *balance >= FEE + sat + 1000 && list.len() < MAX_HTLCS {
                    *balance -= sat;
                    list.push(Htlc {
                        payment: pid(payment),
                        sat,
                        cltv: CLTVS[cltv as usize % CLTVS.len()],
                    });
                }
            }
            PaymentAction::Commit { channel, holder } => {
                let c = cid(channel);
                return self.commit(c, holder, self.sessions[c].draft.clone());
            }
            PaymentAction::RemoveHtlc { channel, index, offered, settle } => {
                let view = &mut self.sessions[cid(channel)].draft;
                let list = if offered { &mut view.offered } else { &mut view.received };
                if !list.is_empty() {
                    let index = index as usize % list.len();
                    // Settlement means moving value to the recipient; failure refunds sender.
                    // Don't invent a legitimate settlement before a preimage/issued marker exists.
                    if !settle || self.model.known(list[index].payment) {
                        let h = list.remove(index);
                        if offered == settle {
                            view.counterparty_sat += h.sat;
                        } else {
                            view.holder_sat += h.sat;
                        }
                    }
                }
            }
            PaymentAction::Reveal { channel, payment } => {
                self.reveal(cid(channel), pid(payment))?;
            }
            PaymentAction::AdvanceTime(step) => {
                self.clock.set(
                    self.clock.now()
                        + Duration::from_secs(TIME_STEPS[step as usize % TIME_STEPS.len()]),
                );
            }
            PaymentAction::Heartbeat => self.heartbeat(),
            PaymentAction::BadBalance { channel } => {
                let c = cid(channel);
                let session = &self.sessions[c];
                // Probe from a synchronized committed view (ignoring draft edits) so no
                // uncommitted or asymmetric balance gain can mask the injected loss.
                if session.holder.offered.is_empty()
                    && session.holder.received.is_empty()
                    && session.counterparty.offered.is_empty()
                    && session.counterparty.received.is_empty()
                    && session.holder.holder_sat == session.counterparty.holder_sat
                {
                    let mut candidate = session.holder.clone();
                    let loss = self.model.excess + 20_000;
                    if candidate.holder_sat > loss + FEE + 1000 {
                        candidate.holder_sat -= loss;
                        candidate.counterparty_sat += loss;
                        if !self.commit(c, true, candidate)? {
                            return Err(Status::internal("bad balance action accepted"));
                        }
                    }
                }
            }
            PaymentAction::RevokeHolder { channel } => {
                return self.revoke_holder(cid(channel));
            }
        }
        Ok(false)
    }

    fn validity(&self, validity: u8) -> (u64, u32) {
        let now = self.clock.now().as_secs();
        match validity % 4 {
            0 => (now, 3600),
            1 => (now + MAX_CLOCK_SKEW.as_secs() + 1, 3600),
            2 => (now - 7200, 60),
            _ => (now, 0), // now + MIN_INVOICE_EXPIRY == created + expiry + MAX_CLOCK_SKEW
        }
    }

    fn invoice_valid(&self, created: u64, expiry: u64) -> bool {
        let now = self.clock.now().as_secs();
        created <= now + MAX_CLOCK_SKEW.as_secs()
            && now + MIN_INVOICE_EXPIRY.as_secs() <= created + expiry + MAX_CLOCK_SKEW.as_secs()
    }

    fn authorize(
        &mut self,
        p: usize,
        kind: u8,
        amount_msat: u64,
        variant: u8,
        validity: u8,
    ) -> Result<(), Status> {
        let now = self.clock.now().as_secs();
        let (created, expiry) = self.validity(validity);
        let invoice = (kind > 0).then(|| {
            payment_invoice::outgoing(kind == 2, hash(p), amount_msat, created, expiry, variant)
        });
        let auth = Authorization {
            invoice_hash: invoice.as_ref().map_or(hash(p).0, |v| v.invoice_hash()),
            amount_msat,
            created: if kind == 0 { now } else { created },
            expiry: if kind == 0 { 60 } else { expiry as u64 },
            keysend: kind == 0,
            payee: payment_invoice::payee(),
        };
        // API ordering matters: expiry, capacity, duplicate identity, then velocity.
        let error = if kind > 0 && !self.invoice_valid(created, expiry as u64) {
            Some("policy")
        } else if self.model.auth.iter().flatten().count() >= MAX_INVOICES {
            Some("capacity")
        } else if self.model.auth[p].as_ref().is_some_and(|v| v.invoice_hash != auth.invoice_hash) {
            Some("conflict")
        } else {
            None
        };
        let before = error.is_some().then(|| self.snapshot());
        let result = if let Some(invoice) = invoice {
            self.node.add_invoice(invoice)
        } else {
            self.node.add_keysend(auth.payee, hash(p), amount_msat)
        };
        if let Some(error) = error {
            self.expect_api_error(result.map(|_| ()), error)?;
            assert_eq!(self.snapshot(), before.unwrap(), "rejected authorization changed state");
        } else {
            let duplicate = self.model.auth[p].is_some();
            let accepted = duplicate || self.model.velocity_insert(now, amount_msat);
            match result {
                Ok(actual) if actual == accepted => {}
                other =>
                    return Err(Status::internal(format!(
                        "authorization expected {accepted}, got {other:?}"
                    ))),
            }
            if accepted && !duplicate {
                self.model.auth[p] = Some(auth);
                self.model.payments[p].get_or_insert_with(Tracked::default);
            }
        }
        Ok(())
    }

    fn issue(
        &mut self,
        p: usize,
        bolt12: bool,
        amount_msat: u64,
        variant: u8,
        validity: u8,
    ) -> Result<(), Status> {
        let (created, expiry) = self.validity(validity);
        let (invoice_hash, unsigned_bolt12, raw_bolt11) = if bolt12 {
            let invoice = payment_invoice::unsigned_bolt12(
                self.node.get_bolt12_pubkey(),
                hash(p),
                payment_invoice::offer_amount_msat(amount_msat, variant),
                amount_msat,
                created,
                expiry,
                variant,
            );
            // Compute identity from the fixture before calling the signer.
            let identity = *invoice.as_ref().as_digest().as_ref();
            (identity, Some(invoice), None)
        } else {
            let raw = payment_invoice::raw_bolt11(hash(p), amount_msat, created, expiry, variant);
            let identity = raw.signable_hash();
            (identity, None, Some(raw))
        };
        let error = if bolt12 && !self.invoice_valid(created, expiry as u64) {
            Some("policy")
        } else if self.model.issued.iter().flatten().count() >= MAX_INVOICES {
            Some("capacity")
        } else if self.model.issued[p].as_ref().is_some_and(|v| v.auth.invoice_hash != invoice_hash)
        {
            Some("conflict")
        } else {
            None
        };
        let before = error.is_some().then(|| self.snapshot());
        let result = if let Some(invoice) = unsigned_bolt12 {
            self.node.sign_bolt12_invoice(&invoice).map(|_| ())
        } else {
            self.node.sign_bolt11_invoice(raw_bolt11.unwrap()).map(|_| ())
        };
        if let Some(error) = error {
            self.expect_api_error(result, error)?;
            assert_eq!(self.snapshot(), before.unwrap(), "rejected issuance changed state");
        } else {
            result
                .map_err(|s| Status::internal(format!("valid issued invoice rejected: {s:?}")))?;
            if amount_msat > 0 && self.model.issued[p].is_none() {
                self.model.issued[p] = Some(Issued {
                    auth: Authorization {
                        invoice_hash,
                        amount_msat,
                        created,
                        expiry: expiry as u64,
                        keysend: false,
                        payee: if bolt12 {
                            self.node.get_bolt12_pubkey()
                        } else {
                            self.node.get_id()
                        },
                    },
                    fulfilled: false,
                });
            }
        }
        Ok(())
    }

    fn expect_api_error(&self, result: Result<(), Status>, expected: &str) -> Result<(), Status> {
        match result {
            Err(s)
                if match expected {
                    "policy" => is_expected_policy_status(&s),
                    "capacity" =>
                        s.code() == Code::FailedPrecondition
                            && s.message().starts_with("too many invoices"),
                    "conflict" =>
                        s.code() == Code::FailedPrecondition
                            && s.message().contains("already have a different"),
                    _ => false,
                } =>
                Ok(()),
            other => Err(Status::internal(format!("expected {expected} rejection, got {other:?}"))),
        }
    }

    fn query(&self, p: usize, matching: bool) -> Result<(), Status> {
        let mut identity = self.model.auth[p].as_ref().map_or(hash(p).0, |a| a.invoice_hash);
        if !matching {
            identity[0] ^= 1;
        }
        let result = self.node.has_payment(&hash(p), &identity);
        match (&self.model.auth[p], matching, result) {
            (None, _, Ok(false)) | (Some(_), true, Ok(true)) => Ok(()),
            (Some(_), false, Err(s))
                if s.code() == Code::FailedPrecondition
                    && s.message().contains("already have a different") =>
                Ok(()),
            (_, _, other) =>
                Err(Status::internal(format!("authorization query mismatch: {other:?}"))),
        }
    }

    fn validate_holder(&mut self, c: usize, view: &View) -> Result<(), Status> {
        let s = &self.sessions[c];
        let info = view.info(true);
        let sig = Signature::from_compact(&[0; 64]).unwrap();
        let sigs = vec![sig; info.offered_htlcs.len() + info.received_htlcs.len()];
        self.node.with_channel(&s.id, |chan| {
            chan.validate_holder_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                s.hn,
                2000,
                view.holder_sat - FEE,
                view.counterparty_sat,
                info.offered_htlcs,
                info.received_htlcs,
                &sig,
                &sigs,
            )
        })
    }

    fn revoke_holder_raw(&mut self, c: usize) -> Result<(), Status> {
        let s = &self.sessions[c];
        self.node
            .with_channel(&s.id, |chan| chan.revoke_previous_holder_commitment(s.hn).map(|_| ()))?;
        self.sessions[c].hn += 1;
        Ok(())
    }

    fn sign_counterparty(&mut self, c: usize, view: &View) -> Result<(), Status> {
        let s = &self.sessions[c];
        let info = view.info(false);
        self.node.with_channel(&s.id, |chan| {
            chan.sign_counterparty_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                &s.point(s.cn),
                s.cn,
                2000,
                view.holder_sat - FEE,
                view.counterparty_sat,
                info.offered_htlcs,
                info.received_htlcs,
            )
            .map(|_| ())
        })?;
        // A sign has already applied payments, even if a later revocation fails. The counter
        // changes only after signing; run_enforcing treats a revocation failure as unexpected.
        if s.cn > 0 {
            self.node.with_channel(&s.id, |chan| {
                chan.validate_counterparty_revocation(s.cn - 1, &s.secret(s.cn - 1))
            })?;
        }
        self.sessions[c].cn += 1;
        Ok(())
    }

    fn predict_commit(
        &self,
        c: usize,
        holder: bool,
        candidate: &View,
    ) -> ([bool; PAYMENTS], [(u64, u64); PAYMENTS], Option<u64>, bool) {
        let s = &self.sessions[c];
        let mut relevant = [false; PAYMENTS];
        let mut flows = [(0, 0); PAYMENTS];
        let mut hview = s.holder.clone();
        let mut cview = s.counterparty.clone();
        if holder {
            hview = candidate.clone();
        } else {
            cview = candidate.clone();
        }
        let old_claimable = s.claimable(&self.model);
        let new_claimable = hview.claimable(&self.model).min(cview.claimable(&self.model));
        let next_excess =
            self.model.excess.checked_add(new_claimable).and_then(|v| v.checked_sub(old_claimable));
        let mut reject = next_excess.is_none();
        for p in 0..PAYMENTS {
            let previous_key = s.holder.has(p) || s.counterparty.has(p);
            let outgoing_key = hview.sum(p, true) > 0 || cview.sum(p, true) > 0;
            let incoming_key = hview.sum(p, false) > 0 && cview.sum(p, false) > 0;
            relevant[p] = previous_key || outgoing_key || incoming_key;
            if !relevant[p] {
                continue;
            }
            flows[p] = (
                hview.sum(p, false).min(cview.sum(p, false)),
                hview.sum(p, true).max(cview.sum(p, true)),
            );
            let existing = self.model.payments[p].as_ref();
            let (mut incoming, mut outgoing) = flows[p];
            // The implementation validates the CLTV delta against the candidate
            // commitment's own HTLCs for this payment, merged with the extrema
            // recorded on the payment (#590, upstream !948): the commitment that
            // introduces a bad delta is the one that is rejected. Both views are
            // from our perspective: `offered` is our outgoing, `received` our
            // incoming (as in apply_model_commit).
            let cand_incoming =
                candidate.received.iter().filter(|h| h.payment == p).map(|h| h.cltv).min();
            let cand_outgoing =
                candidate.offered.iter().filter(|h| h.payment == p).map(|h| h.cltv).max();
            let (recorded_incoming, recorded_outgoing) = existing
                .map_or((None, None), |payment| (payment.incoming_min, payment.outgoing_max));
            let incoming_min = match (recorded_incoming, cand_incoming) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let outgoing_max = match (recorded_outgoing, cand_outgoing) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            if let (Some(inc), Some(out)) = (incoming_min, outgoing_max) {
                reject |= inc <= out || inc - out < CLTV_DELTA;
            }
            if let Some(payment) = existing {
                for other in 0..CHANNELS {
                    if c != other {
                        incoming += payment.incoming[other];
                        outgoing += payment.outgoing[other];
                    }
                }
            }
            let incoming_msat = incoming * 1000;
            let outgoing_msat = outgoing * 1000;
            let allowance =
                self.model.auth[p].as_ref().map_or(0, |a| a.amount_msat + FEE_ALLOWANCE_MSAT);
            let mut balance_bad = outgoing_msat > incoming_msat + allowance;
            if let Some(auth) = &self.model.auth[p] {
                if outgoing_msat >= incoming_msat + auth.amount_msat {
                    let fee = outgoing_msat - incoming_msat - auth.amount_msat;
                    balance_bad |= fee * 100 / auth.amount_msat.max(1) > 10;
                }
            }
            // TODO(331): existing, uninvoiced routed payments may temporarily go out of
            // balance while LDK removes an incoming HTLC before delivering the preimage,
            // as long as total outgoing does not grow (#589).
            let allow_existing_unbalanced = self.model.auth[p].is_none()
                && existing.is_some_and(|payment| outgoing <= payment.outgoing.iter().sum::<u64>());
            if balance_bad && !allow_existing_unbalanced {
                reject = true;
            }
        }
        (relevant, flows, next_excess, reject)
    }

    fn apply_model_commit(
        &mut self,
        c: usize,
        holder: bool,
        candidate: View,
        relevant: [bool; PAYMENTS],
        flows: [(u64, u64); PAYMENTS],
        next_excess: u64,
    ) {
        self.model.excess = next_excess;
        for p in 0..PAYMENTS {
            if !relevant[p] {
                continue;
            }
            let tracked = self.model.payments[p].get_or_insert_with(Tracked::default);
            let incoming: u64 = tracked
                .incoming
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != c)
                .map(|(_, v)| v)
                .sum::<u64>()
                + flows[p].0;
            let outgoing: u64 = tracked
                .outgoing
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != c)
                .map(|(_, v)| v)
                .sum::<u64>()
                + flows[p].1;
            if let Some(issued) = &mut self.model.issued[p] {
                if tracked.preimage.is_none()
                    && incoming >= outgoing + issued.auth.amount_msat / 1000
                {
                    issued.fulfilled = true;
                    tracked.preimage = Some([0; 32]); // issued-invoice fulfillment marker
                }
            }
            tracked.incoming[c] = flows[p].0;
            tracked.outgoing[c] = flows[p].1;
            for h in candidate.received.iter().filter(|h| h.payment == p) {
                tracked.incoming_min = Some(tracked.incoming_min.map_or(h.cltv, |v| v.min(h.cltv)));
            }
            for h in candidate.offered.iter().filter(|h| h.payment == p) {
                tracked.outgoing_max = Some(tracked.outgoing_max.map_or(h.cltv, |v| v.max(h.cltv)));
            }
        }
        if holder {
            self.sessions[c].holder = candidate;
        } else {
            self.sessions[c].counterparty = candidate;
        }
    }

    /// Return true on a predicted policy rejection. No success is accepted just because the
    /// request was exploratory: the bounded ledger predicts payment and balance policy.
    /// Holder commits validate and stage `next_holder_commit_info` without revoking;
    /// `RevokeHolder` later applies the staged commitment to `NodeState`.
    fn commit(&mut self, c: usize, holder: bool, candidate: View) -> Result<bool, Status> {
        let (relevant, flows, next_excess, reject) = self.predict_commit(c, holder, &candidate);
        let before = reject.then(|| self.snapshot());
        let result = if holder {
            self.validate_holder(c, &candidate)
        } else {
            self.sign_counterparty(c, &candidate)
        };
        if reject {
            match result {
                Err(status) if is_expected_policy_status(&status) => {
                    assert_eq!(
                        self.snapshot(),
                        before.unwrap(),
                        "rejected commitment changed signer state"
                    );
                    return Ok(true);
                }
                other =>
                    return Err(Status::internal(format!(
                        "invalid payment commitment expected policy error, got {other:?}"
                    ))),
            }
        }
        result.map_err(|s| Status::internal(format!("ledger-valid commitment rejected: {s:?}")))?;
        if holder {
            self.sessions[c].pending_holder = Some(candidate);
        } else {
            self.apply_model_commit(
                c,
                false,
                candidate,
                relevant,
                flows,
                next_excess.expect("predicted valid excess balance"),
            );
        }
        Ok(false)
    }

    fn revoke_holder(&mut self, c: usize) -> Result<bool, Status> {
        let Some(pending) = self.sessions[c].pending_holder.clone() else {
            let before = self.snapshot();
            let result = self.revoke_holder_raw(c);
            return match result {
                Err(status) if is_expected_policy_status(&status) => {
                    assert_eq!(
                        self.snapshot(),
                        before,
                        "rejected holder revocation changed signer state"
                    );
                    Ok(true)
                }
                other => Err(Status::internal(format!(
                    "holder revocation without pending validation expected policy error, got {other:?}"
                ))),
            };
        };
        let (relevant, flows, next_excess, reject) = self.predict_commit(c, true, &pending);
        let before = reject.then(|| self.snapshot());
        let result = self.revoke_holder_raw(c);
        if reject {
            return match result {
                Err(status) if is_expected_policy_status(&status) => {
                    assert_eq!(
                        self.snapshot(),
                        before.unwrap(),
                        "rejected holder revocation changed signer state"
                    );
                    Ok(true)
                }
                other => Err(Status::internal(format!(
                    "invalid pending holder revocation expected policy error, got {other:?}"
                ))),
            };
        }
        result
            .map_err(|s| Status::internal(format!("pending holder revocation rejected: {s:?}")))?;
        self.sessions[c].pending_holder = None;
        self.apply_model_commit(
            c,
            true,
            pending,
            relevant,
            flows,
            next_excess.expect("predicted valid excess balance"),
        );
        Ok(false)
    }

    fn reveal(&mut self, c: usize, p: usize) -> Result<(), Status> {
        let next_excess = if self.model.auth[p].is_none() {
            match &self.model.payments[p] {
                Some(tracked) if tracked.preimage.is_none() => {
                    let incoming = tracked.incoming.iter().sum::<u64>();
                    let outgoing = tracked.outgoing.iter().sum::<u64>();
                    Some(
                        self.model
                            .excess
                            .checked_add(incoming)
                            .and_then(|v| v.checked_sub(outgoing)),
                    )
                }
                _ => None,
            }
        } else {
            None
        };
        let reject = matches!(next_excess, Some(None));
        let before = reject.then(|| self.snapshot());
        // Unknown preimages are legitimate no-ops. A known issued invoice may be fulfilled
        // without a routed-payment entry. A duplicate must not charge excess a second time.
        let result = self.node.with_channel(&self.sessions[c].id, |chan| {
            chan.htlcs_fulfilled(vec![PaymentPreimage(preimage(p))])
        });
        if reject {
            return match result {
                Err(status) if is_expected_policy_status(&status) => {
                    assert_eq!(
                        self.snapshot(),
                        before.unwrap(),
                        "rejected preimage reveal changed signer state"
                    );
                    Ok(())
                }
                other => Err(Status::internal(format!(
                    "unbalanced preimage reveal expected policy error, got {other:?}"
                ))),
            };
        }
        result.map_err(|s| Status::internal(format!("valid preimage reveal rejected: {s:?}")))?;
        if let Some(issued) = &mut self.model.issued[p] {
            issued.fulfilled = true;
        }
        if let Some(tracked) = &mut self.model.payments[p] {
            if tracked.preimage.is_none() {
                if let Some(Some(excess)) = next_excess {
                    self.model.excess = excess;
                }
                tracked.preimage = Some(preimage(p));
            }
        }
        Ok(())
    }

    fn heartbeat(&mut self) {
        self.node.get_heartbeat();
        let now = self.clock.now().as_secs();
        for p in 0..PAYMENTS {
            if let Some(issued) = &self.model.issued[p] {
                if now >= issued.auth.created + issued.auth.expiry + 86_400 {
                    self.model.issued[p] = None;
                }
            }
            if let Some(auth) = &self.model.auth[p] {
                let payment = self.model.payments[p].as_ref().expect("authorized payment entry");
                let complete =
                    payment.preimage.is_some() || payment.outgoing.iter().all(|v| *v == 0);
                let grace = if auth.keysend { 0 } else { 86_400 };
                if now > auth.created + auth.expiry + grace && complete {
                    self.model.auth[p] = None;
                    self.model.payments[p] = None;
                }
            }
            if self.model.auth[p].is_none()
                && self.model.issued[p].is_none()
                && self.model.payments[p]
                    .as_ref()
                    .is_some_and(|v| v.incoming.iter().chain(&v.outgoing).all(|a| *a == 0))
            {
                self.model.payments[p] = None;
            }
        }
    }

    fn check_auth(actual: &PaymentState, expected: &Authorization, fulfilled: bool) {
        assert_eq!(actual.invoice_hash, expected.invoice_hash);
        assert_eq!(actual.amount_msat, expected.amount_msat);
        assert_eq!(actual.payee, expected.payee);
        assert_eq!(actual.duration_since_epoch.as_secs(), expected.created);
        assert_eq!(actual.expiry_duration.as_secs(), expected.expiry);
        assert_eq!(actual.is_fulfilled, fulfilled);
        assert_eq!(matches!(actual.payment_type, PaymentType::Keysend), expected.keysend);
    }

    fn check_model(&self) {
        let state = self.node.get_state();
        assert_eq!(state.excess_amount, self.model.excess, "excess balance");
        assert_eq!(state.invoices.len(), self.model.auth.iter().flatten().count());
        assert_eq!(state.issued_invoices.len(), self.model.issued.iter().flatten().count());
        assert_eq!(state.payments.len(), self.model.payments.iter().flatten().count());
        for p in 0..PAYMENTS {
            let h = hash(p);
            if let Some(auth) = &self.model.auth[p] {
                Self::check_auth(state.invoices.get(&h).expect("authorization"), auth, false);
            }
            if let Some(issued) = &self.model.issued[p] {
                Self::check_auth(
                    state.issued_invoices.get(&h).expect("issued invoice"),
                    &issued.auth,
                    issued.fulfilled,
                );
            }
            if let Some(expected) = &self.model.payments[p] {
                let actual = state.payments.get(&h).expect("payment accounting entry");
                assert_eq!(
                    actual.preimage.map(|v| v.0),
                    expected.preimage,
                    "preimage/fulfillment marker for {p}"
                );
                assert_eq!(
                    actual.incoming_cltv_min, expected.incoming_min,
                    "incoming CLTV for {p}"
                );
                assert_eq!(
                    actual.outgoing_cltv_max, expected.outgoing_max,
                    "outgoing CLTV for {p}"
                );
                assert!(actual
                    .incoming
                    .keys()
                    .chain(actual.outgoing.keys())
                    .all(|key| self.sessions.iter().any(|s| &s.id == key)));
                for (c, session) in self.sessions.iter().enumerate() {
                    assert_eq!(
                        actual.incoming.get(&session.id).copied().unwrap_or(0),
                        expected.incoming[c],
                        "incoming {p} channel {c}"
                    );
                    assert_eq!(
                        actual.outgoing.get(&session.id).copied().unwrap_or(0),
                        expected.outgoing[c],
                        "outgoing {p} channel {c}"
                    );
                }
            }
        }
        let mut buckets = vec![0; 12];
        for (epoch, value) in &self.model.charges {
            buckets[((self.model.velocity_epoch - epoch) / 300) as usize] += value;
        }
        assert_eq!(state.velocity_control.buckets, buckets, "velocity buckets");
        assert_eq!(state.velocity_control.start_sec, self.model.velocity_epoch);
        assert_eq!(state.velocity_control.limit, VELOCITY_LIMIT_MSAT);
        drop(state); // Never hold node state while acquiring a channel slot.
        for session in &self.sessions {
            self.node
                .with_channel(&session.id, |chan| {
                    assert_eq!(chan.enforcement_state.next_holder_commit_num, session.hn);
                    assert_eq!(chan.enforcement_state.next_counterparty_commit_num, session.cn);
                    assert_eq!(chan.enforcement_state.next_counterparty_revoke_num, session.cn - 1);
                    assert_eq!(
                        chan.enforcement_state.current_holder_commit_info,
                        Some(session.holder.info(true))
                    );
                    assert_eq!(
                        chan.enforcement_state
                            .next_holder_commit_info
                            .as_ref()
                            .map(|(info, _)| info),
                        session.pending_holder.as_ref().map(|v| v.info(true)).as_ref()
                    );
                    assert_eq!(
                        chan.enforcement_state.current_counterparty_commit_info,
                        Some(session.counterparty.info(false))
                    );
                    Ok(())
                })
                .unwrap();
        }
    }

    /// Canonical semantic snapshot: excludes last_summary (logging cache) and includes all
    /// node accounting and commitment enforcement state. Locks are acquired separately.
    fn snapshot(&self) -> String {
        let mut snapshot = {
            let state = self.node.get_state();
            let mut parts = vec![format!(
                "{} {:?} {:?}",
                state.excess_amount, state.velocity_control, state.fee_velocity_control
            )];
            for p in 0..PAYMENTS {
                parts.push(format!(
                    "{:?} {:?} {:?}",
                    state.invoices.get(&hash(p)),
                    state.issued_invoices.get(&hash(p)),
                    state.payments.get(&hash(p))
                ));
            }
            parts.join("\n")
        };
        for session in &self.sessions {
            snapshot.push_str(
                &self
                    .node
                    .with_channel(&session.id, |chan| Ok(format!("{:?}", chan.enforcement_state)))
                    .unwrap(),
            );
        }
        snapshot
    }
}

impl Default for NodePaymentsFuzz {
    fn default() -> Self {
        Self::new()
    }
}

pub fn decode_payment_actions(bytes: &[u8]) -> Option<Vec<PaymentAction>> {
    Vec::<PaymentAction>::arbitrary_take_rest(Unstructured::new(bytes)).ok()
}

/// Inverse of the derived Arbitrary encoding. Existing channel encodings are untouched.
pub fn encode_payment_actions(actions: &[PaymentAction]) -> Vec<u8> {
    let mut bytes = vec![];
    for action in actions {
        bytes.push(1); // Vec element present
        let (variant, fields): (u64, Vec<u8>) = match *action {
            PaymentAction::Authorize { payment, kind, amount, variant, validity } =>
                (0, vec![payment, kind, amount, variant, validity]),
            PaymentAction::Issue { payment, bolt12, amount, variant, validity } =>
                (1, vec![payment, u8::from(bolt12), amount, variant, validity]),
            PaymentAction::Query { payment, matching } => (2, vec![payment, u8::from(matching)]),
            PaymentAction::AddHtlc { channel, payment, offered, amount, cltv } =>
                (3, vec![channel, payment, u8::from(offered), amount, cltv]),
            PaymentAction::Commit { channel, holder } => (4, vec![channel, u8::from(holder)]),
            PaymentAction::RemoveHtlc { channel, index, offered, settle } =>
                (5, vec![channel, index, u8::from(offered), u8::from(settle)]),
            PaymentAction::Reveal { channel, payment } => (6, vec![channel, payment]),
            PaymentAction::AdvanceTime(step) => (7, vec![step]),
            PaymentAction::Heartbeat => (8, vec![]),
            PaymentAction::BadBalance { channel } => (9, vec![channel]),
            PaymentAction::RevokeHolder { channel } => (10, vec![channel]),
        };
        push_variant(&mut bytes, variant, VARIANTS);
        bytes.extend(fields);
    }
    bytes
}

/// Reviewed scenarios; a seed's expected outcome is tested, not inferred from a no-crash run.
pub fn enforcing_node_payment_seeds() -> Vec<(&'static str, Vec<PaymentAction>)> {
    use PaymentAction::*;
    let auth = |p, kind, a| Authorize { payment: p, kind, amount: a, variant: 0, validity: 0 };
    let add = |c, p, offered, a, cltv| AddHtlc { channel: c, payment: p, offered, amount: a, cltv };
    let both = |c| {
        vec![
            Commit { channel: c, holder: true },
            RevokeHolder { channel: c },
            Commit { channel: c, holder: false },
        ]
    };
    let mut seeds = vec![
        ("empty", vec![]),
        (
            "authorization_identity",
            vec![
                auth(0, 0, 3),
                auth(0, 0, 6),
                Query { payment: 0, matching: true },
                Query { payment: 0, matching: false },
            ],
        ),
        (
            "invoice_conflict",
            vec![
                auth(0, 1, 3),
                auth(0, 1, 3),
                Authorize { payment: 0, kind: 1, amount: 3, variant: 1, validity: 0 },
                auth(0, 2, 3),
                auth(0, 0, 3),
            ],
        ),
        ("keysend_invoice_conflict", vec![auth(0, 0, 3), auth(0, 1, 3), auth(0, 2, 3)]),
        (
            "invoice_validity",
            (1..=2)
                .flat_map(|kind| {
                    (0..4).map(move |validity| Authorize {
                        payment: kind * 4 + validity,
                        kind,
                        amount: 3,
                        variant: 0,
                        validity,
                    })
                })
                .collect(),
        ),
        (
            "velocity_recovery",
            vec![auth(0, 0, 6), auth(1, 0, 6), auth(2, 0, 3), AdvanceTime(7), auth(2, 0, 3)],
        ),
        (
            "capacity_and_duplicate",
            (0..5)
                .map(|p| auth(p, 0, 1))
                .chain([auth(0, 0, 1), AdvanceTime(4), Heartbeat, auth(4, 0, 1)])
                .collect(),
        ),
        (
            "unknown_preimage",
            vec![
                Reveal { channel: 0, payment: 15 },
                Query { payment: 15, matching: true },
                Heartbeat,
            ],
        ),
        ("bad_balance", vec![BadBalance { channel: 0 }, BadBalance { channel: 2 }]),
    ];
    for (name, kind, variant) in [
        ("keysend_settle", 0, 0),
        ("bolt11_settle", 1, 0),
        ("bolt12_settle", 2, 0),
        ("bolt12_amountless_offer_settle", 2, payment_invoice::AMOUNTLESS_OFFER),
    ] {
        let mut actions = vec![
            Authorize { payment: 0, kind, amount: 3, variant, validity: 0 },
            add(0, 0, true, 3, 0),
        ];
        actions.extend(both(0));
        actions.extend([
            Reveal { channel: 0, payment: 0 },
            Reveal { channel: 1, payment: 0 },
            RemoveHtlc { channel: 0, index: 0, offered: true, settle: true },
        ]);
        actions.extend(both(0));
        actions.extend([AdvanceTime(9), AdvanceTime(1), Heartbeat]);
        seeds.push((name, actions));
    }
    for (name, bolt12, variant) in [
        ("issued_bolt11", false, 0),
        ("issued_bolt12", true, 0),
        ("issued_bolt12_amountless_offer", true, payment_invoice::AMOUNTLESS_OFFER),
    ] {
        let mut actions = vec![
            Issue { payment: 0, bolt12, amount: 3, variant, validity: 0 },
            add(0, 0, false, 2, 4),
        ];
        actions.extend(both(0)); // partial receipt must not fulfill 20_000 sat invoice
        actions.push(add(1, 0, false, 2, 4));
        actions.extend(both(1)); // both channels together pay the invoice
        actions.push(Reveal { channel: 0, payment: 0 }); // marker is already fulfilled
        for c in 0..2 {
            actions.push(RemoveHtlc { channel: c, index: 0, offered: false, settle: true });
            actions.extend(both(c));
        }
        actions.extend([AdvanceTime(9), AdvanceTime(1), Heartbeat]);
        seeds.push((name, actions));
    }
    for (name, bolt12) in [("issued_bolt11_identity", false), ("issued_bolt12_identity", true)] {
        let mut actions = vec![Issue { payment: 0, bolt12, amount: 0, variant: 0, validity: 0 }];
        for p in 0..5 {
            actions.push(Issue { payment: p, bolt12, amount: 3, variant: 0, validity: 0 });
            actions.push(Issue { payment: p, bolt12, amount: 3, variant: 1, validity: 0 });
        }
        actions.extend([
            Issue { payment: 0, bolt12, amount: 3, variant: 0, validity: 0 },
            AdvanceTime(9),
            Heartbeat,
        ]);
        seeds.push((name, actions));
    }
    seeds.push((
        "issued_validity",
        (0..4)
            .flat_map(|validity| {
                [false, true].map(move |bolt12| Issue {
                    payment: validity * 2 + u8::from(bolt12),
                    bolt12,
                    amount: 3,
                    variant: 0,
                    validity,
                })
            })
            .collect(),
    ));
    for (name, amount_idx, rejected) in
        [("fee_exact", 4, false), ("fee_excess", 5, true), ("unauthorized", 3, true)]
    {
        let mut actions = if name == "unauthorized" { vec![] } else { vec![auth(0, 1, 3)] };
        actions.push(add(0, 0, true, amount_idx, 0));
        actions.extend(both(0));
        if !rejected {
            actions.push(Reveal { channel: 0, payment: 0 });
        }
        seeds.push((name, actions));
    }
    let mut amountless_overpay = vec![
        Authorize {
            payment: 0,
            kind: 2,
            amount: 3,
            variant: payment_invoice::AMOUNTLESS_OFFER,
            validity: 0,
        },
        add(0, 0, true, 5, 0),
    ];
    amountless_overpay.extend(both(0));
    seeds.push(("bolt12_amountless_offer_overpay", amountless_overpay));
    let mut multipart = vec![auth(0, 0, 3), add(0, 0, true, 2, 0)];
    multipart.extend(both(0));
    multipart.push(add(1, 0, true, 2, 0));
    multipart.extend(both(1));
    multipart.push(add(2, 0, true, 2, 0)); // 30_000 total against 20_000 authorization
    multipart.extend(both(2));
    seeds.push(("multipart_overpay", multipart));
    let mut retry = vec![auth(0, 0, 3), add(0, 0, true, 3, 0)];
    retry.extend(both(0));
    retry.push(RemoveHtlc { channel: 0, index: 0, offered: true, settle: false });
    retry.extend(both(0));
    retry.push(add(1, 0, true, 3, 0));
    retry.extend(both(1));
    seeds.push(("failure_retry", retry));
    for (name, cltv) in
        [("routing_fee", 4), ("cltv_exact", 2), ("cltv_insufficient", 1), ("cltv_inverted", 0)]
    {
        let mut actions = vec![add(0, 0, false, 4, cltv)];
        actions.extend(both(0));
        actions.push(add(1, 0, true, 3, 0));
        actions.extend(both(1));
        actions.extend([
            Reveal { channel: 1, payment: 0 },
            Reveal { channel: 0, payment: 0 },
            RemoveHtlc { channel: 1, index: 0, offered: true, settle: true },
        ]);
        actions.extend(both(1));
        actions.push(RemoveHtlc { channel: 0, index: 0, offered: false, settle: true });
        actions.extend(both(0));
        actions.push(Heartbeat);
        seeds.push((name, actions));
    }
    // The order of the upstream reproducer for #590: the counterparty commitment
    // is the first one to carry the bad outgoing HTLC. It must be the one rejected.
    let mut cp_first = vec![add(0, 0, false, 4, 1)];
    cp_first.extend(both(0));
    cp_first.push(add(1, 0, true, 3, 0));
    cp_first.push(Commit { channel: 1, holder: false });
    seeds.push(("cltv_insufficient_counterparty_first", cp_first));
    let mut pending = vec![auth(0, 0, 3), add(0, 0, true, 3, 0)];
    pending.extend(both(0));
    pending.extend([
        AdvanceTime(4),
        Heartbeat,
        Reveal { channel: 0, payment: 0 },
        RemoveHtlc { channel: 0, index: 0, offered: true, settle: true },
    ]);
    pending.extend(both(0));
    pending.push(Heartbeat);
    let mut concurrent =
        vec![auth(0, 0, 3), auth(1, 1, 3), add(0, 0, true, 3, 0), add(0, 1, true, 3, 0)];
    concurrent.extend(both(0));
    concurrent.extend([
        Reveal { channel: 1, payment: 0 },
        RemoveHtlc { channel: 0, index: 0, offered: true, settle: true },
        RemoveHtlc { channel: 0, index: 0, offered: true, settle: false },
        Commit { channel: 0, holder: false },
        Commit { channel: 0, holder: true },
        RevokeHolder { channel: 0 },
    ]);
    seeds.push(("concurrent_success_failure", concurrent));
    seeds.push((
        "issued_preimage_without_htlc",
        vec![
            Issue { payment: 0, bolt12: true, amount: 3, variant: 0, validity: 0 },
            Reveal { channel: 2, payment: 0 },
            Reveal { channel: 0, payment: 0 },
            Heartbeat,
        ],
    ));
    seeds.push((
        "subsat_authorization",
        vec![
            auth(0, 0, 10),
            auth(1, 1, 17),
            auth(2, 2, 10),
            add(0, 0, true, 3, 0),
            Commit { channel: 0, holder: true },
            RevokeHolder { channel: 0 },
            Commit { channel: 0, holder: false },
        ],
    ));
    seeds.push(("prune_pending", pending));
    seeds.push((
        "interleaved_holder_validate_revoke",
        vec![
            auth(0, 0, 3),
            auth(1, 0, 3),
            add(0, 0, true, 3, 0),
            add(1, 1, true, 3, 0),
            Commit { channel: 0, holder: true },
            Commit { channel: 1, holder: true },
            RevokeHolder { channel: 0 },
            RevokeHolder { channel: 1 },
            Commit { channel: 0, holder: false },
            Commit { channel: 1, holder: false },
        ],
    ));
    seeds.push(("revoke_without_validate", vec![RevokeHolder { channel: 0 }]));
    seeds.push((
        "revalidate_holder_before_revoke",
        vec![
            auth(0, 0, 3),
            add(0, 0, true, 2, 0),
            Commit { channel: 0, holder: true },
            add(0, 0, true, 2, 0),
            Commit { channel: 0, holder: true },
            RevokeHolder { channel: 0 },
            Commit { channel: 0, holder: false },
        ],
    ));
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn rejects(name: &str) -> bool {
        matches!(
            name,
            "unauthorized"
                | "fee_excess"
                | "bolt12_amountless_offer_overpay"
                | "multipart_overpay"
                | "cltv_insufficient"
                | "cltv_insufficient_counterparty_first"
                | "cltv_inverted"
                | "revoke_without_validate"
        )
    }

    fn seed(name: &str) -> NodePaymentsFuzz {
        let actions =
            enforcing_node_payment_seeds().into_iter().find(|(n, _)| *n == name).expect(name).1;
        let mut harness = NodePaymentsFuzz::new();
        let expected =
            if rejects(name) { RunOutcome::ExpectedPolicyError } else { RunOutcome::Completed };
        assert_eq!(harness.run_enforcing(actions), expected, "seed {name}");
        harness
    }

    #[test]
    fn payment_seeds_have_required_outcomes() {
        for (name, _) in enforcing_node_payment_seeds() {
            seed(name);
        }
    }

    #[test]
    fn outgoing_settlement_cleans_up_without_charging_excess() {
        for name in
            ["keysend_settle", "bolt11_settle", "bolt12_settle", "bolt12_amountless_offer_settle"]
        {
            let h = seed(name);
            assert_eq!(h.sessions[0].draft.counterparty_sat, INITIAL_HOLDER + 20_000);
            assert!(h.model.auth[0].is_none());
            assert!(h.model.payments[0].is_none());
            assert_eq!(h.model.excess, 0);
        }
    }

    #[test]
    fn route_earns_fee_once_and_prunes_finished_forward() {
        let h = seed("routing_fee");
        assert_eq!(h.model.excess, 2000);
        assert!(h.model.payments[0].is_none());
        assert_eq!(h.sessions[0].draft.holder_sat, INITIAL_HOLDER + 22_000);
        assert_eq!(h.sessions[1].draft.holder_sat, INITIAL_HOLDER - 20_000);
    }

    #[test]
    fn authorization_is_shared_and_rejected_commit_keeps_other_channels() {
        let h = seed("multipart_overpay");
        let p = h.model.payments[0].as_ref().unwrap();
        assert_eq!(p.outgoing, [10_000, 10_000, 0]);
        assert_eq!(h.sessions[2].hn, 1);
        assert_eq!(h.model.auth[0].as_ref().unwrap().amount_msat, 20_000_000);
    }

    #[test]
    fn changed_keysend_amount_does_not_replace_original_authorization() {
        let h = seed("authorization_identity");
        assert_eq!(h.model.auth[0].as_ref().unwrap().amount_msat, 20_000_000);
        assert_eq!(h.model.charges.len(), 1);
    }

    #[test]
    fn velocity_rejection_ages_buckets_then_recovers() {
        let h = seed("velocity_recovery");
        assert_eq!(h.model.auth.iter().flatten().count(), 3);
        assert_eq!(h.model.charges.iter().map(|(_, a)| a).sum::<u64>(), 20_000_000);
    }

    #[test]
    fn issued_invoice_requires_both_commitments_and_aggregate_receipt() {
        for (bolt12, variant) in [(false, 0), (true, 0), (true, payment_invoice::AMOUNTLESS_OFFER)]
        {
            let mut h = NodePaymentsFuzz::new();
            h.apply(PaymentAction::Issue { payment: 0, bolt12, amount: 3, variant, validity: 0 })
                .unwrap();
            h.apply(PaymentAction::AddHtlc {
                channel: 0,
                payment: 0,
                offered: false,
                amount: 3,
                cltv: 4,
            })
            .unwrap();
            assert!(!h.apply(PaymentAction::Commit { channel: 0, holder: true }).unwrap());
            h.check_model();
            assert!(!h.model.issued[0].as_ref().unwrap().fulfilled);
            assert!(!h.apply(PaymentAction::RevokeHolder { channel: 0 }).unwrap());
            h.check_model();
            assert!(!h.model.issued[0].as_ref().unwrap().fulfilled);
            assert!(!h.apply(PaymentAction::Commit { channel: 0, holder: false }).unwrap());
            h.check_model();
            assert!(h.model.issued[0].as_ref().unwrap().fulfilled);
            assert_eq!(h.model.payments[0].as_ref().unwrap().preimage, Some([0; 32]));
        }
    }

    #[test]
    fn pending_outgoing_survives_expired_keysend_pruning() {
        let mut h = NodePaymentsFuzz::new();
        let actions = enforcing_node_payment_seeds()
            .into_iter()
            .find(|(n, _)| *n == "prune_pending")
            .unwrap()
            .1;
        // Stop after time advance + first heartbeat, before preimage or settlement.
        assert_eq!(h.run_enforcing(actions[..7].to_vec()), RunOutcome::Completed);
        assert!(h.model.auth[0].is_some());
        assert_eq!(h.model.payments[0].as_ref().unwrap().outgoing[0], 20_000);
    }

    #[test]
    fn same_hash_multipart_htlcs_sum_within_one_channel() {
        let mut h = NodePaymentsFuzz::new();
        use PaymentAction::*;
        assert_eq!(
            h.run_enforcing(vec![
                Authorize { payment: 0, kind: 0, amount: 3, variant: 0, validity: 0 },
                AddHtlc { channel: 0, payment: 0, offered: true, amount: 2, cltv: 0 },
                AddHtlc { channel: 0, payment: 0, offered: true, amount: 2, cltv: 0 },
                Commit { channel: 0, holder: false },
                Commit { channel: 0, holder: true },
                RevokeHolder { channel: 0 },
            ]),
            RunOutcome::Completed
        );
        assert_eq!(h.model.payments[0].as_ref().unwrap().outgoing[0], 20_000);
    }

    #[test]
    fn keysend_prune_time_is_strict_and_velocity_duplicate_is_free() {
        let mut h = NodePaymentsFuzz::new();
        use PaymentAction::*;
        assert_eq!(
            h.run_enforcing(vec![
                Authorize { payment: 0, kind: 0, amount: 3, variant: 0, validity: 0 },
                AdvanceTime(3),
                Heartbeat,
                Authorize { payment: 0, kind: 0, amount: 6, variant: 0, validity: 0 },
            ]),
            RunOutcome::Completed
        );
        assert!(h.model.auth[0].is_some(), "exact expiry is retained");
        assert_eq!(h.model.charges.iter().map(|(_, value)| value).sum::<u64>(), 20_000_000);
        assert_eq!(h.run_enforcing(vec![AdvanceTime(1), Heartbeat]), RunOutcome::Completed);
        assert!(h.model.auth[0].is_none(), "one second past expiry is pruned");
    }

    #[test]
    fn checked_in_payment_seeds_match_encoder() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/node_payments_enforcing");
        let seeds = enforcing_node_payment_seeds();
        let mut actual: Vec<_> = fs::read_dir(&dir)
            .expect("generate payment seeds")
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        let mut expected: Vec<_> = seeds.iter().map(|(n, _)| n.to_string()).collect();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        for (name, actions) in seeds {
            let encoded = encode_payment_actions(&actions);
            assert_eq!(decode_payment_actions(&encoded), Some(actions), "{name}");
            assert_eq!(
                fs::read(dir.join(name)).unwrap(),
                encoded,
                "stale seed {name}; run gen_corpus"
            );
        }
    }

    #[test]
    fn bad_balance_ignores_uncommitted_and_asymmetric_gains() {
        use PaymentAction::*;
        // Uncommitted draft gain with empty HTLC lists must not trigger a false positive.
        let mut h = NodePaymentsFuzz::new();
        assert_eq!(
            h.run_enforcing(vec![
                Authorize { payment: 0, kind: 0, amount: 3, variant: 0, validity: 0 },
                Reveal { channel: 0, payment: 0 },
                AddHtlc { channel: 0, payment: 0, offered: false, amount: 6, cltv: 0 },
                RemoveHtlc { channel: 0, index: 0, offered: false, settle: true },
                BadBalance { channel: 0 },
            ]),
            RunOutcome::Completed
        );
        // Holder-only committed gain (holder_sat > counterparty.holder_sat) must also be skipped.
        assert_eq!(
            h.run_enforcing(vec![
                Commit { channel: 0, holder: true },
                RevokeHolder { channel: 0 },
                BadBalance { channel: 0 },
            ]),
            RunOutcome::Completed
        );
    }

    #[test]
    fn reveal_rejects_unbalanced_routed_payment() {
        use PaymentAction::*;
        let mut h = NodePaymentsFuzz::new();
        assert_eq!(
            h.run_enforcing(vec![
                AddHtlc { channel: 0, payment: 0, offered: false, amount: 3, cltv: 4 },
                Commit { channel: 0, holder: true },
                RevokeHolder { channel: 0 },
                Commit { channel: 0, holder: false },
                AddHtlc { channel: 1, payment: 0, offered: true, amount: 3, cltv: 0 },
                Commit { channel: 1, holder: true },
                RevokeHolder { channel: 1 },
                RemoveHtlc { channel: 0, index: 0, offered: false, settle: false },
                Commit { channel: 0, holder: true },
                RevokeHolder { channel: 0 },
                Reveal { channel: 1, payment: 0 },
            ]),
            RunOutcome::Completed
        );
        assert!(h.model.payments[0].as_ref().unwrap().preimage.is_none());
    }

    #[test]
    fn uninvoiced_routed_payment_cannot_grow_while_unbalanced() {
        use PaymentAction::*;
        let mut h = NodePaymentsFuzz::new();
        assert_eq!(
            h.run_enforcing(vec![
                AddHtlc { channel: 0, payment: 0, offered: false, amount: 1, cltv: 4 },
                Commit { channel: 0, holder: true },
                RevokeHolder { channel: 0 },
                Commit { channel: 0, holder: false },
                AddHtlc { channel: 1, payment: 0, offered: true, amount: 3, cltv: 0 },
                Commit { channel: 1, holder: true },
            ]),
            RunOutcome::ExpectedPolicyError
        );
    }

    #[test]
    fn interleaved_holder_validate_and_revoke_across_channels() {
        use PaymentAction::*;
        let mut h = NodePaymentsFuzz::new();
        assert_eq!(
            h.run_enforcing(vec![
                Authorize { payment: 0, kind: 0, amount: 3, variant: 0, validity: 0 },
                Authorize { payment: 1, kind: 0, amount: 3, variant: 0, validity: 0 },
                AddHtlc { channel: 0, payment: 0, offered: true, amount: 3, cltv: 0 },
                AddHtlc { channel: 1, payment: 1, offered: true, amount: 3, cltv: 0 },
                Commit { channel: 0, holder: true },
                Commit { channel: 1, holder: true },
            ]),
            RunOutcome::Completed
        );
        // Validating without revoking stages next_holder_commit_info without applying payments.
        assert!(h.sessions[0].pending_holder.is_some());
        assert!(h.sessions[1].pending_holder.is_some());
        assert_eq!(h.sessions[0].hn, 1);
        assert_eq!(h.sessions[1].hn, 1);
        assert_eq!(h.model.payments[0].as_ref().unwrap().outgoing, [0, 0, 0]);
        assert_eq!(h.model.payments[1].as_ref().unwrap().outgoing, [0, 0, 0]);
        assert_eq!(
            h.run_enforcing(vec![RevokeHolder { channel: 0 }, RevokeHolder { channel: 1 }]),
            RunOutcome::Completed
        );
        assert!(h.sessions[0].pending_holder.is_none());
        assert!(h.sessions[1].pending_holder.is_none());
        assert_eq!(h.sessions[0].hn, 2);
        assert_eq!(h.sessions[1].hn, 2);
        assert_eq!(h.model.payments[0].as_ref().unwrap().outgoing, [20_000, 0, 0]);
        assert_eq!(h.model.payments[1].as_ref().unwrap().outgoing, [0, 20_000, 0]);
    }

    #[test]
    fn revoke_holder_rejects_stale_excess_underflow() {
        use PaymentAction::*;
        let mut h = NodePaymentsFuzz::new();
        // Stage an offered HTLC on channel 0 while preimage is unknown (no balance loss yet),
        // then reveal the preimage before revoking so the pending commitment would now reduce
        // claimable balance below excess_amount (0). Revocation re-validates and rejects it.
        assert_eq!(
            h.run_enforcing(vec![
                Authorize { payment: 0, kind: 0, amount: 3, variant: 0, validity: 0 },
                AddHtlc { channel: 0, payment: 0, offered: true, amount: 3, cltv: 0 },
                Commit { channel: 0, holder: true },
                Reveal { channel: 0, payment: 0 },
                RevokeHolder { channel: 0 },
            ]),
            RunOutcome::ExpectedPolicyError
        );
        assert!(h.sessions[0].pending_holder.is_some());
        assert_eq!(h.sessions[0].hn, 1);
    }

    #[test]
    fn invoices_and_replay_are_deterministic() {
        let a = payment_invoice::outgoing(true, hash(0), 20_000_000, START, 3600, 0);
        let b = payment_invoice::outgoing(true, hash(0), 20_000_000, START, 3600, 0);
        assert_eq!(a.invoice_hash(), b.invoice_hash());
        let a = seed("routing_fee");
        let b = seed("routing_fee");
        assert_eq!(a.snapshot(), b.snapshot());
    }
}
