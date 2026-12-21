//! Enforcing fuzzer for node-owned channel lifecycle.
//!
//! The channel harness starts after `setup_channel`. This one starts from a bare node and drives
//! `new_channel`, `setup_channel`, `forget_channel`, heartbeat pruning of stubs, mutual close, and
//! the existing commitment actions once a channel is ready.
//!
//! Lifecycle preconditions and rejected setups leave node state unchanged, so the run continues
//! past them. A policy rejection from mutual close or a commitment action ends the run, because
//! the commitment oracle can no longer track the channel.

use arbitrary::{Arbitrary, Unstructured};
use lightning_signer::bitcoin::bip32::DerivationPath;
use lightning_signer::bitcoin::hashes::Hash;
use lightning_signer::bitcoin::{OutPoint, ScriptBuf, Txid};
use lightning_signer::channel::{ChannelId, ChannelSetup, CommitmentType};
use lightning_signer::node::Node;
use lightning_signer::policy::simple_validator::SimpleValidatorFactory;
use lightning_signer::util::status::{Code, Status};
use lightning_signer::util::test_utils::{
    init_node, make_test_channel_setup, make_testnet_header, TEST_NODE_CONFIG, TEST_SEED,
};
use lightning_signer::wallet::Wallet;
use std::str::FromStr;
use std::sync::Arc;

use crate::channel::{
    encode_action, is_bad_action, is_expected_policy_status, make_policy, Action, ChannelFuzz,
    PolicyMode, RunOutcome, CHANNEL_VALUE_SAT, ENFORCING_PUSH_SAT,
};
use crate::encoding::{encode_int_in_range, push_variant};

/// How many channel map entries this harness allows. Production policy allows 1000, which a
/// fuzzer will not reach. Four makes the `too many channels` precondition reachable.
///
/// `Node::new_channel` counts map entries, not channels. A ready channel with a permanent id has
/// two entries, so between two and four channels fit.
const LIFECYCLE_MAX_CHANNELS: usize = 4;

/// Empty-block steps in one [`LifecycleAction::AdvanceBlocks`]. Seven blocks age a stub past
/// the testnet stub prune threshold (height difference greater than 6).
const MAX_BLOCK_STEP: u8 = 8;

/// Mutual-close fee that lands in the testnet feerate window for two p2wpkh outputs.
///
/// The commitment harness uses a 10_000 sat fee because commitment transactions are heavier.
/// `sign_mutual_close_tx_phase2` checks the close transaction's own weight.
const MUTUAL_CLOSE_FEE_SAT: u64 = 2_000;

/// Added to the counterparty output so a bad close disagrees with both commitments by more than
/// policy epsilon (10_000 sat) while keeping the fee inside the allowed range.
const BAD_CLOSE_DELTA_SAT: u64 = 50_000;

const PEER_A: [u8; 33] = [1; 33];
const PEER_B: [u8; 33] = [2; 33];

const LIFECYCLE_VARIANT_COUNT: u64 = 8;
const SETUP_KIND_COUNT: u64 = 7;

/// Which `ChannelSetup` a [`LifecycleAction::Setup`] builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Arbitrary)]
pub enum SetupKind {
    /// Outbound static-remote channel with the enforcing push amount.
    Good,
    /// `CommitmentType::Legacy`, which policy rejects.
    UnsafeType,
    /// Push larger than the channel value.
    PushUnderflow,
    /// Contest delay below the policy minimum.
    BadDelay,
    /// Holder shutdown script that the wallet cannot spend and that is not allowlisted.
    BadShutdown,
    /// `setup_channel` for an id that was never created.
    Missing,
    /// Second setup whose parameters differ from the ready channel.
    DifferentSetup,
}

/// One step in the node-channel lifecycle fuzzer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Arbitrary)]
pub enum LifecycleAction {
    NewChannel {
        dbid: u8,
        peer_a: bool,
    },
    Setup {
        index: u8,
        kind: SetupKind,
        use_permanent_id: bool,
    },
    Forget {
        index: u8,
        permanent: bool,
    },
    AdvanceBlocks(
        #[arbitrary(with = |u: &mut Unstructured| u.int_in_range(0..=MAX_BLOCK_STEP))] u8,
    ),
    Heartbeat,
    MutualClose {
        index: u8,
    },
    BadMutualClose {
        index: u8,
    },
    Commitment {
        index: u8,
        action: Action,
    },
}

/// Node plus the channels the harness has created.
pub struct NodeChannelFuzz {
    node: Arc<Node>,
    slots: Vec<Slot>,
    funding_counter: u32,
    holder_wallet_path: DerivationPath,
    holder_script: ScriptBuf,
    counterparty_script: ScriptBuf,
}

struct Slot {
    id0: ChannelId,
    dbid: u64,
    peer_a: bool,
    permanent_id: Option<ChannelId>,
    setup: Option<ChannelSetup>,
    session: Option<ChannelFuzz>,
}

impl NodeChannelFuzz {
    /// Enforcing node with no channels.
    pub fn new() -> Self {
        let mut policy = make_policy(PolicyMode::Enforcing);
        policy.max_channels = LIFECYCLE_MAX_CHANNELS;
        let node = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
        node.set_validator_factory(Arc::new(SimpleValidatorFactory::new_with_policy(policy)));
        let holder_wallet_path = DerivationPath::from_str("m/7").expect("wallet path");
        let holder_script =
            node.get_native_address(&holder_wallet_path).expect("wallet address").script_pubkey();
        Self {
            node,
            slots: Vec::new(),
            funding_counter: 1,
            holder_wallet_path,
            holder_script,
            counterparty_script: counterparty_shutdown_script(),
        }
    }

    /// Run actions under enforcing semantics.
    ///
    /// A tagged-bad action that the node accepts is [`RunOutcome::Unexpected`]. Lifecycle
    /// preconditions and rejected setups are skipped. A policy failure from mutual close or a
    /// commitment action stops the run without crashing. Anything else is a crash.
    pub fn run_enforcing(&mut self, data: Vec<LifecycleAction>) -> RunOutcome {
        for action in data {
            #[cfg(feature = "debug")]
            println!("{:?}", action);
            match self.apply_action(action) {
                Ok(true) => {
                    return RunOutcome::Unexpected(Status::internal(
                        "bad action succeeded when policy error was expected",
                    ));
                }
                Ok(false) => {}
                Err(status) => return classify_lifecycle_error(status),
            }
        }
        RunOutcome::Completed
    }

    /// `Ok(true)` means a tagged-bad action was accepted.
    fn apply_action(&mut self, action: LifecycleAction) -> Result<bool, Status> {
        match action {
            LifecycleAction::NewChannel { dbid, peer_a } => self.new_channel(dbid, peer_a),
            LifecycleAction::Setup { index, kind, use_permanent_id } =>
                self.setup(index, kind, use_permanent_id),
            LifecycleAction::Forget { index, permanent } => self.forget(index, permanent),
            LifecycleAction::AdvanceBlocks(count) => {
                self.advance_blocks(count)?;
                Ok(false)
            }
            LifecycleAction::Heartbeat => {
                self.heartbeat()?;
                Ok(false)
            }
            LifecycleAction::MutualClose { index } => self.mutual_close(index, false),
            LifecycleAction::BadMutualClose { index } => self.mutual_close(index, true),
            LifecycleAction::Commitment { index, action } => self.commitment(index, action),
        }
    }

    fn new_channel(&mut self, dbid: u8, peer_a: bool) -> Result<bool, Status> {
        let dbid = u64::from(dbid);
        let peer = if peer_a { PEER_A } else { PEER_B };
        let channel_id = match self.node.new_channel(dbid, &peer, &self.node) {
            Ok((channel_id, _)) => channel_id,
            Err(status) => return skip_if_expected(status),
        };
        if self.slots.iter().any(|slot| slot.id0 == channel_id) {
            return Ok(false);
        }
        self.slots.push(Slot {
            id0: channel_id,
            dbid,
            peer_a,
            permanent_id: None,
            setup: None,
            session: None,
        });
        Ok(false)
    }

    fn setup(
        &mut self,
        index: u8,
        kind: SetupKind,
        use_permanent_id: bool,
    ) -> Result<bool, Status> {
        if kind == SetupKind::Missing {
            let missing = ChannelId::new_from_peer_id_and_oid(&[9u8; 33], u64::MAX);
            let setup = self.good_setup();
            return self.try_bad_setup(&missing, setup);
        }

        let Some(i) = self.slot_index(index) else {
            return Ok(false);
        };
        let id0 = self.slots[i].id0.clone();

        // Tagged-bad setups. A ready channel rejects them as a different setup before policy
        // runs. A stub reaches the policy check.
        let setup = match kind {
            SetupKind::Good => return self.setup_good(i, use_permanent_id),
            SetupKind::DifferentSetup => {
                let Some(mut setup) = self.slots[i].setup.clone() else {
                    return Ok(false);
                };
                setup.push_value_msat = setup.push_value_msat.saturating_add(1_000);
                setup
            }
            SetupKind::UnsafeType => {
                let mut setup = self.good_setup();
                setup.commitment_type = CommitmentType::Legacy;
                setup
            }
            SetupKind::PushUnderflow => {
                let mut setup = self.good_setup();
                setup.push_value_msat =
                    setup.channel_value_sat.saturating_mul(1000).saturating_add(1);
                setup
            }
            SetupKind::BadDelay => {
                let mut setup = self.good_setup();
                setup.holder_selected_contest_delay = 0;
                setup
            }
            SetupKind::BadShutdown => {
                let mut setup = self.good_setup();
                setup.holder_shutdown_script = Some(ScriptBuf::from(vec![0x6a]));
                setup
            }
            SetupKind::Missing => unreachable!(),
        };
        self.try_bad_setup(&id0, setup)
    }

    fn setup_good(&mut self, i: usize, use_permanent_id: bool) -> Result<bool, Status> {
        let id0 = self.slots[i].id0.clone();
        if let Some(setup) = self.slots[i].setup.clone() {
            let permanent = self.slots[i].permanent_id.clone();
            self.call_setup(&id0, permanent, setup)?;
            return Ok(false);
        }
        let permanent = use_permanent_id
            .then(|| permanent_channel_id(self.slots[i].peer_a, self.slots[i].dbid));
        let setup = self.good_setup();
        self.call_setup(&id0, permanent.clone(), setup.clone())?;
        if let Some(permanent) = &permanent {
            let owner = self.node.with_channel(permanent, |chan| Ok(chan.id0.clone()))?;
            if owner != id0 {
                return Err(Status::internal(format!(
                    "permanent id {permanent} resolves to {owner}, expected {id0}"
                )));
            }
        }
        // Each ready slot gets its own `ChannelFuzz`, and each starts `hash_counter` at zero, so
        // the Nth HTLC on different slots reuses the same `payment_hash`. The node tracks invoices
        // and routed payments by `payment_hash` across all channels, so identical offered HTLCs on
        // two channels aggregate against a single authorization and can be rejected by
        // `policy-routing-balanced`. That is expected policy behavior (see the
        // `same_hash_two_channels` seed), surfaced as `ExpectedPolicyError`, not a crash.
        let session = ChannelFuzz::from_ready(
            Arc::clone(&self.node),
            id0,
            CHANNEL_VALUE_SAT - ENFORCING_PUSH_SAT,
            ENFORCING_PUSH_SAT,
        )?;
        let slot = &mut self.slots[i];
        slot.permanent_id = permanent;
        slot.setup = Some(setup);
        slot.session = Some(session);
        Ok(false)
    }

    /// `setup_channel` validates before it changes node state, so an expected rejection lets
    /// the run continue. Acceptance is a crash.
    fn try_bad_setup(&self, channel_id0: &ChannelId, setup: ChannelSetup) -> Result<bool, Status> {
        match self.call_setup(channel_id0, None, setup) {
            Ok(()) => Ok(true),
            Err(status) => skip_if_expected(status),
        }
    }

    fn forget(&mut self, index: u8, permanent: bool) -> Result<bool, Status> {
        let Some(i) = self.slot_index(index) else {
            return Ok(false);
        };
        let id = if permanent {
            match &self.slots[i].permanent_id {
                Some(id) => id.clone(),
                None => return Ok(false),
            }
        } else {
            self.slots[i].id0.clone()
        };
        self.node.forget_channel(&id)?;
        self.drop_removed_stubs();
        Ok(false)
    }

    fn advance_blocks(&self, count: u8) -> Result<(), Status> {
        let mut tracker = self.node.get_tracker();
        for _ in 0..count {
            let (header, proof) = make_testnet_header(tracker.tip(), tracker.height());
            tracker
                .add_block(header, proof)
                .map_err(|err| Status::internal(format!("add_block failed: {err:?}")))?;
        }
        Ok(())
    }

    fn heartbeat(&mut self) -> Result<(), Status> {
        let heartbeat = self.node.get_heartbeat().heartbeat;
        let (tip_hash, tip_height) = {
            let tracker = self.node.get_tracker();
            (tracker.tip().0.block_hash(), tracker.height())
        };
        if heartbeat.chain_height != tip_height || heartbeat.chain_tip != tip_hash {
            return Err(Status::internal(format!(
                "heartbeat tip {}@{} differs from tracker tip {tip_hash}@{tip_height}",
                heartbeat.chain_tip, heartbeat.chain_height
            )));
        }
        self.drop_removed_stubs();
        Ok(())
    }

    fn mutual_close(&mut self, index: u8, bad: bool) -> Result<bool, Status> {
        let Some(i) = self.ready_slot(index)? else {
            return Ok(false);
        };
        let to_counterparty =
            self.slots[i].session.as_ref().expect("ready slot").counterparty_value_sat();
        let (to_holder, to_counterparty) = close_amounts(to_counterparty, bad);
        let id0 = self.slots[i].id0.clone();
        let holder_script = self.holder_script.clone();
        let counterparty_script = self.counterparty_script.clone();
        let path = self.holder_wallet_path.clone();
        self.node.with_channel(&id0, |chan| {
            chan.sign_mutual_close_tx_phase2(
                to_holder,
                to_counterparty,
                &Some(holder_script),
                &Some(counterparty_script),
                &path,
            )?;
            Ok(())
        })?;
        Ok(bad)
    }

    fn commitment(&mut self, index: u8, action: Action) -> Result<bool, Status> {
        let bad = is_bad_action(&action);
        let Some(i) = self.ready_slot(index)? else {
            return Ok(false);
        };
        self.slots[i].session.as_mut().expect("ready slot").apply_action(action)?;
        Ok(bad)
    }

    fn call_setup(
        &self,
        channel_id0: &ChannelId,
        permanent: Option<ChannelId>,
        setup: ChannelSetup,
    ) -> Result<(), Status> {
        self.node.setup_channel(
            channel_id0.clone(),
            permanent,
            setup,
            &DerivationPath::master(),
        )?;
        Ok(())
    }

    fn good_setup(&mut self) -> ChannelSetup {
        let mut setup = make_test_channel_setup();
        setup.push_value_msat = ENFORCING_PUSH_SAT * 1000;
        setup.funding_outpoint = self.next_funding_outpoint();
        assert_eq!(setup.channel_value_sat, CHANNEL_VALUE_SAT);
        setup
    }

    fn next_funding_outpoint(&mut self) -> OutPoint {
        let mut txid = [4u8; 32];
        txid[..4].copy_from_slice(&self.funding_counter.to_le_bytes());
        self.funding_counter = self.funding_counter.wrapping_add(1);
        OutPoint { txid: Txid::from_slice(&txid).expect("32-byte txid"), vout: 0 }
    }

    fn slot_index(&self, index: u8) -> Option<usize> {
        if self.slots.is_empty() {
            None
        } else {
            Some(usize::from(index) % self.slots.len())
        }
    }

    /// Slot with a harness session, or `None` when the chosen slot is still a stub.
    fn ready_slot(&self, index: u8) -> Result<Option<usize>, Status> {
        let Some(i) = self.slot_index(index) else {
            return Ok(None);
        };
        if self.slots[i].session.is_some() {
            return Ok(Some(i));
        }
        match self.node.with_channel(&self.slots[i].id0, |_| Ok(())) {
            Ok(()) => Err(Status::internal("ready channel missing harness session")),
            Err(status) => skip_if_expected(status).map(|_| None),
        }
    }

    /// Forget and heartbeat pruning remove stubs from the node. Ready slots are kept, so a ready
    /// channel that vanished still surfaces as an error on its next action.
    fn drop_removed_stubs(&mut self) {
        let node = &self.node;
        self.slots.retain(|slot| slot.session.is_some() || node.get_channel(&slot.id0).is_ok());
    }

    #[cfg(test)]
    fn node_has(&self, index: usize) -> bool {
        self.node.get_channel(&self.slots[index].id0).is_ok()
    }

    #[cfg(test)]
    fn has_permanent(&self, index: usize) -> bool {
        self.slots[index].permanent_id.as_ref().is_some_and(|id| self.node.get_channel(id).is_ok())
    }

    #[cfg(test)]
    fn is_ready(&self, index: usize) -> bool {
        self.slots[index].session.is_some()
    }

    #[cfg(test)]
    fn is_channel_closed(&self, index: usize) -> bool {
        let id = self.slots[index].id0.clone();
        self.node
            .with_channel(&id, |chan| Ok(chan.enforcement_state.channel_closed))
            .expect("ready channel")
    }
}

/// Permanent id unique per peer and dbid.
///
/// `ChannelId::new_from_oid(dbid)` ignores the peer, and `setup_channel` overwrites an existing
/// map entry, so a shared permanent id would silently move to the second channel. The trailing
/// eight bytes stay `dbid` because `forget_channel` raises the dbid high-water mark from them.
fn permanent_channel_id(peer_a: bool, dbid: u64) -> ChannelId {
    let mut nonce = ChannelId::new_from_oid(dbid).inner().clone();
    nonce[0] = if peer_a { PEER_A[0] } else { PEER_B[0] };
    ChannelId::new(&nonce)
}

fn close_amounts(to_counterparty: u64, bad: bool) -> (u64, u64) {
    let to_counterparty =
        if bad { to_counterparty.saturating_add(BAD_CLOSE_DELTA_SAT) } else { to_counterparty };
    let to_holder =
        CHANNEL_VALUE_SAT.saturating_sub(to_counterparty).saturating_sub(MUTUAL_CLOSE_FEE_SAT);
    (to_holder, to_counterparty)
}

fn counterparty_shutdown_script() -> ScriptBuf {
    let mut bytes = vec![0x00, 0x14];
    bytes.extend_from_slice(&[0xbe; 20]);
    ScriptBuf::from(bytes)
}

fn classify_lifecycle_error(status: Status) -> RunOutcome {
    if is_expected_lifecycle_status(&status) {
        RunOutcome::ExpectedPolicyError
    } else {
        RunOutcome::Unexpected(status)
    }
}

/// Continue past an expected rejection. Anything else propagates.
fn skip_if_expected(status: Status) -> Result<bool, Status> {
    if is_expected_lifecycle_status(&status) {
        Ok(false)
    } else {
        Err(status)
    }
}

/// Policy statuses, plus lifecycle preconditions that are not signer bugs.
///
/// `InvalidArgument` and a failed precondition without `policy failure:` are crashes for the
/// channel target. Here, missing channels, stubs, a repeated setup, and the channel cap are
/// ordinary results of arbitrary action order.
pub fn is_expected_lifecycle_status(status: &Status) -> bool {
    if is_expected_policy_status(status) {
        return true;
    }
    let msg = status.message();
    match status.code() {
        Code::InvalidArgument =>
            msg.contains("channel does not exist")
                || msg.contains("no such channel")
                || msg.contains("channel not ready")
                || msg.contains("channel already ready with different setup")
                // Splice-era twin of the same precondition: a different
                // setup on a ready channel outside the splice flow.
                || msg.contains("incompatible splice setup"),
        Code::FailedPrecondition => msg.contains("too many channels"),
        _ => false,
    }
}

/// Decode libFuzzer input bytes into lifecycle actions.
pub fn decode_lifecycle_actions(bytes: &[u8]) -> Option<Vec<LifecycleAction>> {
    let unstructured = Unstructured::new(bytes);
    Vec::<LifecycleAction>::arbitrary_take_rest(unstructured).ok()
}

/// Encode lifecycle actions into libFuzzer input bytes.
pub fn encode_lifecycle_actions(actions: &[LifecycleAction]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for action in actions {
        bytes.push(1);
        bytes.extend(encode_lifecycle_action(action));
    }
    bytes
}

fn encode_setup_kind(bytes: &mut Vec<u8>, kind: SetupKind) {
    let index = match kind {
        SetupKind::Good => 0,
        SetupKind::UnsafeType => 1,
        SetupKind::PushUnderflow => 2,
        SetupKind::BadDelay => 3,
        SetupKind::BadShutdown => 4,
        SetupKind::Missing => 5,
        SetupKind::DifferentSetup => 6,
    };
    push_variant(bytes, index, SETUP_KIND_COUNT);
}

fn encode_lifecycle_action(action: &LifecycleAction) -> Vec<u8> {
    let mut bytes = Vec::new();
    let variant = |bytes: &mut Vec<u8>, index| push_variant(bytes, index, LIFECYCLE_VARIANT_COUNT);
    match action {
        LifecycleAction::NewChannel { dbid, peer_a } => {
            variant(&mut bytes, 0);
            bytes.push(*dbid);
            bytes.push(u8::from(*peer_a));
        }
        LifecycleAction::Setup { index, kind, use_permanent_id } => {
            variant(&mut bytes, 1);
            bytes.push(*index);
            encode_setup_kind(&mut bytes, *kind);
            bytes.push(u8::from(*use_permanent_id));
        }
        LifecycleAction::Forget { index, permanent } => {
            variant(&mut bytes, 2);
            bytes.push(*index);
            bytes.push(u8::from(*permanent));
        }
        LifecycleAction::AdvanceBlocks(count) => {
            variant(&mut bytes, 3);
            bytes.extend(encode_int_in_range(*count, MAX_BLOCK_STEP));
        }
        LifecycleAction::Heartbeat => {
            variant(&mut bytes, 4);
        }
        LifecycleAction::MutualClose { index } => {
            variant(&mut bytes, 5);
            bytes.push(*index);
        }
        LifecycleAction::BadMutualClose { index } => {
            variant(&mut bytes, 6);
            bytes.push(*index);
        }
        LifecycleAction::Commitment { index, action } => {
            variant(&mut bytes, 7);
            bytes.push(*index);
            bytes.extend(encode_action(action));
        }
    }
    bytes
}

/// Checked-in enforcing seeds for the node-channel target.
pub fn enforcing_node_channel_seeds() -> Vec<(&'static str, Vec<LifecycleAction>)> {
    vec![
        ("empty", vec![]),
        (
            "open_and_commitment_cycle",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: true },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::Commitment { index: 0, action: Action::SignCounterparty() },
                LifecycleAction::Commitment {
                    index: 0,
                    action: Action::ValidateCounterpartyRevocation(),
                },
            ],
        ),
        (
            "dbid_reuse",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Forget { index: 0, permanent: false },
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
            ],
        ),
        (
            "unsafe_setup",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::UnsafeType,
                    use_permanent_id: false,
                },
            ],
        ),
        (
            "push_underflow",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::PushUnderflow,
                    use_permanent_id: false,
                },
            ],
        ),
        (
            "bad_delay",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::BadDelay,
                    use_permanent_id: false,
                },
            ],
        ),
        (
            "bad_shutdown",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::BadShutdown,
                    use_permanent_id: false,
                },
            ],
        ),
        (
            "bad_setup_then_good",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::BadDelay,
                    use_permanent_id: false,
                },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
            ],
        ),
        (
            "missing_setup",
            vec![LifecycleAction::Setup {
                index: 0,
                kind: SetupKind::Missing,
                use_permanent_id: false,
            }],
        ),
        (
            "different_setup",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Setup {
                    index: 0,
                    kind: SetupKind::DifferentSetup,
                    use_permanent_id: false,
                },
            ],
        ),
        (
            "too_many_channels",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::NewChannel { dbid: 2, peer_a: false },
                LifecycleAction::NewChannel { dbid: 3, peer_a: false },
                LifecycleAction::NewChannel { dbid: 4, peer_a: false },
                LifecycleAction::NewChannel { dbid: 5, peer_a: false },
            ],
        ),
        (
            "same_dbid_two_peers",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::NewChannel { dbid: 1, peer_a: true },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: true },
                LifecycleAction::Setup { index: 1, kind: SetupKind::Good, use_permanent_id: true },
            ],
        ),
        (
            "same_hash_two_channels",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::NewChannel { dbid: 2, peer_a: false },
                LifecycleAction::Setup { index: 1, kind: SetupKind::Good, use_permanent_id: false },
                // Channel 0: add the first offered keysend (payment hash #1) and drive it through
                // a full cycle. The final Revoke applies it, so the node records 2_000 sat of
                // outgoing for hash #1 against channel 0 (`apply_payments` runs on revoke, not on
                // validate).
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::Commitment {
                    index: 0,
                    action: Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::SignCounterparty() },
                LifecycleAction::Commitment {
                    index: 0,
                    action: Action::ValidateCounterpartyRevocation(),
                },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                // Channel 1: its own `hash_counter` also starts at zero, so this offered keysend
                // reuses payment hash #1. Validating it now aggregates 2_000 (ch0) + 2_000 (ch1)
                // = 4_000 sat of outgoing against the single 2_000 sat keysend and is rejected.
                LifecycleAction::Commitment { index: 1, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 1, action: Action::Revoke },
                LifecycleAction::Commitment {
                    index: 1,
                    action: Action::AddHtlc { cltv_expiry: 20, is_offered: true },
                },
                LifecycleAction::Commitment { index: 1, action: Action::ValidateHolder() },
            ],
        ),
        (
            "forget_stub",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Forget { index: 0, permanent: false },
            ],
        ),
        (
            "forget_ready_then_validate",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Forget { index: 0, permanent: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
            ],
        ),
        (
            "forget_permanent",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: true },
                LifecycleAction::Forget { index: 0, permanent: true },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
            ],
        ),
        (
            "mutual_close_before_commitment",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::MutualClose { index: 0 },
            ],
        ),
        (
            "mutual_close_then_new_commitment",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::MutualClose { index: 0 },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
            ],
        ),
        (
            "mutual_close_with_htlc",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::Commitment {
                    index: 0,
                    action: Action::AddHtlc { cltv_expiry: 20, is_offered: false },
                },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::MutualClose { index: 0 },
            ],
        ),
        (
            "bad_mutual_close",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::BadMutualClose { index: 0 },
            ],
        ),
        (
            "prune_stub",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::NewChannel { dbid: 2, peer_a: true },
                LifecycleAction::Setup { index: 1, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::AdvanceBlocks(7),
                LifecycleAction::Heartbeat,
                LifecycleAction::Commitment { index: 1, action: Action::ValidateHolder() },
            ],
        ),
        (
            "bad_revoke_future",
            vec![
                LifecycleAction::NewChannel { dbid: 1, peer_a: false },
                LifecycleAction::Setup { index: 0, kind: SetupKind::Good, use_permanent_id: false },
                LifecycleAction::Commitment { index: 0, action: Action::ValidateHolder() },
                LifecycleAction::Commitment { index: 0, action: Action::Revoke },
                LifecycleAction::Commitment { index: 0, action: Action::BadRevokeFuture(1) },
            ],
        ),
    ]
}

// these need `RUSTFLAGS=--cfg=fuzzing cargo test` to work
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn outcome(actions: Vec<LifecycleAction>) -> (NodeChannelFuzz, RunOutcome) {
        let mut fuzz = NodeChannelFuzz::new();
        let result = fuzz.run_enforcing(actions);
        (fuzz, result)
    }

    fn seed_outcome(name: &str) -> (NodeChannelFuzz, RunOutcome) {
        let actions = enforcing_node_channel_seeds()
            .into_iter()
            .find(|(seed, _)| *seed == name)
            .unwrap_or_else(|| panic!("no seed named {name}"))
            .1;
        outcome(actions)
    }

    #[test]
    fn test_open_and_commitment_cycle() {
        let (fuzz, result) = seed_outcome("open_and_commitment_cycle");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.is_ready(0));
        assert!(fuzz.node_has(0));
        assert!(fuzz.has_permanent(0));
        assert!(!fuzz.is_channel_closed(0));
    }

    #[test]
    fn test_dbid_reuse_after_forget_is_skipped() {
        let (fuzz, result) = seed_outcome("dbid_reuse");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.slots.is_empty());
    }

    #[test]
    fn test_bad_setups_leave_stub() {
        for name in ["unsafe_setup", "push_underflow", "bad_delay", "bad_shutdown"] {
            let (fuzz, result) = seed_outcome(name);
            assert_eq!(result, RunOutcome::Completed, "{name}");
            assert!(!fuzz.is_ready(0), "{name}");
            assert!(fuzz.node_has(0), "{name}");
        }
    }

    #[test]
    fn test_good_setup_after_rejected_setup() {
        let (fuzz, result) = seed_outcome("bad_setup_then_good");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.is_ready(0));
    }

    #[test]
    fn test_missing_setup_is_skipped() {
        let (fuzz, result) = seed_outcome("missing_setup");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.slots.is_empty());
    }

    #[test]
    fn test_different_setup_keeps_ready_channel() {
        let (fuzz, result) = seed_outcome("different_setup");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.is_ready(0));
        let node_setup =
            fuzz.node.with_channel(&fuzz.slots[0].id0, |chan| Ok(chan.setup.clone())).unwrap();
        assert_eq!(Some(node_setup), fuzz.slots[0].setup);
    }

    #[test]
    fn test_too_many_channels_is_skipped() {
        let (fuzz, result) = seed_outcome("too_many_channels");
        assert_eq!(result, RunOutcome::Completed);
        assert_eq!(fuzz.slots.len(), LIFECYCLE_MAX_CHANNELS);
    }

    #[test]
    fn test_same_dbid_on_two_peers_keeps_distinct_permanent_ids() {
        let (fuzz, result) = seed_outcome("same_dbid_two_peers");
        assert_eq!(result, RunOutcome::Completed);
        for slot in &fuzz.slots {
            let permanent = slot.permanent_id.as_ref().expect("permanent id");
            let owner = fuzz.node.with_channel(permanent, |chan| Ok(chan.id0.clone())).unwrap();
            assert_eq!(owner, slot.id0);
        }
        assert_ne!(fuzz.slots[0].permanent_id, fuzz.slots[1].permanent_id);
    }

    #[test]
    fn test_same_payment_hash_across_channels_is_expected_policy_error() {
        // Each per-channel `ChannelFuzz` restarts `hash_counter`, so the first offered keysend on
        // two channels reuses payment hash #1. VLS keys invoices and routed payments by
        // `payment_hash` node-wide: once channel 0's HTLC is applied (on revoke), validating
        // channel 1's same-hash HTLC aggregates 2_000 + 2_000 = 4_000 sat of outgoing against the
        // single 2_000 sat keysend, so `policy-routing-balanced` rejects it. This is expected
        // policy behavior, not a signer bug, so the run stops with `ExpectedPolicyError`.
        let (fuzz, result) = seed_outcome("same_hash_two_channels");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
        // The rejection is on the second channel's validate; both slots stay ready with the
        // first channel's HTLC still applied to the node's payment state.
        assert!(fuzz.is_ready(0));
        assert!(fuzz.is_ready(1));
    }

    #[test]
    fn test_same_payment_hash_collision_surfaces_routing_balance_error() {
        // The fuzz target maps `ExpectedPolicyError` to a silent no-crash, so replaying the
        // `same_hash_two_channels` seed under libFuzzer shows a reviewer nothing. This test drives
        // the same actions but captures the underlying `Status`, so the exact rejection the crash
        // oracle classifies as expected is visible: `validate_payments` aggregates the two
        // same-hash offered HTLCs node-wide (4_000 sat) against the single 2_000 sat keysend and
        // reports the payment as unbalanced.
        let actions = enforcing_node_channel_seeds()
            .into_iter()
            .find(|(seed, _)| *seed == "same_hash_two_channels")
            .expect("same_hash_two_channels seed exists")
            .1;
        let mut fuzz = NodeChannelFuzz::new();
        let mut terminal = None;
        for action in actions {
            if let Err(status) = fuzz.apply_action(action) {
                terminal = Some(status);
                break;
            }
        }
        let status =
            terminal.expect("cross-channel payment-hash reuse must produce a policy error");
        assert_eq!(status.code(), Code::FailedPrecondition);
        assert!(status.message().contains("policy failure:"), "{status}");
        assert!(status.message().contains("unbalanced payments"), "{status}");
    }

    #[test]
    fn test_forget_stub_drops_slot() {
        let (fuzz, result) = seed_outcome("forget_stub");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.slots.is_empty());
    }

    #[test]
    fn test_forget_ready_leaves_commitment_signing() {
        let (fuzz, result) = seed_outcome("forget_ready_then_validate");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.node_has(0));
        assert!(fuzz.is_ready(0));
    }

    #[test]
    fn test_forget_by_permanent_id_leaves_commitment_signing() {
        let (fuzz, result) = seed_outcome("forget_permanent");
        assert_eq!(result, RunOutcome::Completed);
        assert!(fuzz.has_permanent(0));
        assert!(fuzz.is_ready(0));
    }

    #[test]
    fn test_mutual_close_before_holder_commitment() {
        let (fuzz, result) = seed_outcome("mutual_close_before_commitment");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
        assert!(!fuzz.is_channel_closed(0));
    }

    #[test]
    fn test_mutual_close_then_new_holder_commitment_is_rejected() {
        let (fuzz, result) = seed_outcome("mutual_close_then_new_commitment");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
        assert!(fuzz.is_channel_closed(0));
    }

    #[test]
    fn test_mutual_close_with_pending_htlc() {
        let (fuzz, result) = seed_outcome("mutual_close_with_htlc");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
        assert!(!fuzz.is_channel_closed(0));
    }

    #[test]
    fn test_bad_mutual_close_does_not_succeed() {
        let (fuzz, result) = seed_outcome("bad_mutual_close");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
        assert!(!fuzz.is_channel_closed(0));
    }

    #[test]
    fn test_heartbeat_prunes_aged_stub_and_keeps_ready_channel() {
        let (fuzz, result) = seed_outcome("prune_stub");
        assert_eq!(result, RunOutcome::Completed);
        assert_eq!(fuzz.slots.len(), 1);
        assert!(fuzz.node_has(0));
        assert!(fuzz.is_ready(0));
    }

    #[test]
    fn test_delegated_bad_revoke_future() {
        let (_, result) = seed_outcome("bad_revoke_future");
        assert_eq!(result, RunOutcome::ExpectedPolicyError);
    }

    #[test]
    fn test_fuzz_input_roundtrip() {
        for (name, actions) in enforcing_node_channel_seeds() {
            let bytes = encode_lifecycle_actions(&actions);
            let decoded = decode_lifecycle_actions(&bytes).expect(name);
            assert_eq!(decoded, actions, "{name} bytes={bytes:?}");
        }
    }

    #[test]
    fn test_checked_in_seeds_match_encoder() {
        let seeds_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/node_channel_enforcing");
        let seeds = enforcing_node_channel_seeds();
        let mut on_disk: Vec<String> = fs::read_dir(&seeds_dir)
            .expect("read seeds dir")
            .map(|entry| entry.expect("seed entry").file_name().into_string().unwrap())
            .collect();
        on_disk.sort();
        let mut declared: Vec<String> = seeds.iter().map(|(name, _)| (*name).to_string()).collect();
        declared.sort();
        assert_eq!(on_disk, declared, "seed files differ from `enforcing_node_channel_seeds`");
        for (name, _) in seeds {
            let path = seeds_dir.join(name);
            let bytes = fs::read(&path)
                .unwrap_or_else(|err| panic!("seed {name} at {} missing: {err}", path.display()));
            let decoded = decode_lifecycle_actions(&bytes)
                .unwrap_or_else(|| panic!("seed {name} at {} did not decode", path.display()));
            let reencoded = encode_lifecycle_actions(&decoded);
            assert_eq!(reencoded, bytes, "seed {name} is stale; run `cargo run --bin gen_corpus`");
        }
    }
}
