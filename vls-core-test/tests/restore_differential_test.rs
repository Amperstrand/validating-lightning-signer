//! Differential restore rails (Q4, Ops #183, session vlsq4).
//!
//! The invariant under test: after a **crash-faithful** restart — restore
//! from exactly what the signing paths persisted, with no `persist_all`
//! flush — the restored `NodeState` must equal the live state the signer
//! held when it sent its last reply. `persist_all` is deliberately NOT
//! used before the restore: it would mask the findings by flushing the
//! in-memory state the signer never persisted itself.
//!
//! RED first (2026-12-26):
//! - F-Q4-2 — the hsmd invoice path (`Node::sign_bolt11_invoice`) records
//!   the issued invoice in memory only. `NodeStateEntry` *could* carry it
//!   (`issued_invoices` is in the model) but the call site never persists.
//!   Contrast `Node::add_invoice`, which persists and asserts it did.
//! - F-Q4-1 — the routed-payment ledger (`NodeState.payments`) and the
//!   `excess_amount` register are applied by the signing paths
//!   (`sign_counterparty_commitment_tx*`, `revoke_previous_holder_commitment`)
//!   and are not representable in `NodeStateEntry` at all — no persist call
//!   could save them today. Both gaps are upstream-inherited (blame:
//!   e58c2def 2023-09, 6cd187fb 2022-03, cb2c7791 2021-08).
//!
//! Fixture: two nodes with real `KVVPersister`/`MemoryKVVStore` persisters
//! (the `splice_restore_test.rs` idiom), driven through the fork's own
//! `next_state`/offered-HTLC helpers (the `revoke_holder_*` unit-test flow,
//! which exercises the A1/A3/A4 signing paths of the persistence
//! inventory). Isolated regtest, synthetic keys only.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use lightning_signer::bitcoin;
use lightning_signer::bitcoin::bip32::DerivationPath;
use lightning_signer::bitcoin::hashes::sha256;
use lightning_signer::bitcoin::hashes::Hash;
use lightning_signer::bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use lightning_signer::channel::ChannelBase;
use lightning_signer::invoice::Invoice;
use lightning_signer::lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning_signer::lightning_invoice::{
    Currency, InvoiceBuilder, PaymentSecret, RawBolt11Invoice,
};
use lightning_signer::node::{Node, NodeServices};
use lightning_signer::persist::Persist;
use lightning_signer::policy::simple_validator::{
    make_default_simple_policy, SimpleValidatorFactory,
};
use lightning_signer::util::clock::StandardClock;
use lightning_signer::util::test_utils::htlc::make_htlc;
use lightning_signer::util::test_utils::{
    make_genesis_starting_time_factory, make_test_channel_setup_with_points, next_state,
    TEST_NODE_CONFIG, TEST_SEED,
};
use vls_persist::kvv::memory::MemoryKVVStore;
use vls_persist::kvv::{JsonFormat, KVVPersister};

fn kvv_services(signer_id: [u8; 16]) -> (Arc<KVVPersister<MemoryKVVStore, JsonFormat>>, NodeServices) {
    let persister: Arc<KVVPersister<MemoryKVVStore, JsonFormat>> =
        Arc::new(KVVPersister(MemoryKVVStore::new(signer_id), JsonFormat));
    let services = NodeServices {
        validator_factory: Arc::new(SimpleValidatorFactory::new()),
        starting_time_factory: make_genesis_starting_time_factory(bitcoin::Network::Testnet),
        persister: persister.clone() as Arc<dyn Persist>,
        clock: Arc::new(StandardClock()),
        trusted_oracle_pubkeys: vec![],
    };
    (persister, services)
}

/// The router's factory mirrors the `revoke_holder_*` unit fixture:
/// enforce_balance on, so the excess register participates.
fn kvv_services_router(
    signer_id: [u8; 16],
) -> (Arc<KVVPersister<MemoryKVVStore, JsonFormat>>, NodeServices) {
    let (persister, mut services) = kvv_services(signer_id);
    let mut policy = make_default_simple_policy(bitcoin::Network::Testnet);
    policy.enforce_balance = true;
    services.validator_factory = Arc::new(SimpleValidatorFactory::new_with_policy(policy));
    (persister, services)
}

fn build_raw_bolt11(hash: &PaymentHash, amount_msat: u64) -> RawBolt11Invoice {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    InvoiceBuilder::new(Currency::Bitcoin)
        .duration_since_epoch(now)
        .amount_milli_satoshis(amount_msat)
        .payment_hash(sha256::Hash::from_slice(&hash.0).unwrap())
        .payment_secret(PaymentSecret([0u8; 32]))
        .description("q4 differential rail".to_string())
        .build_raw()
        .unwrap()
}

/// An `Invoice` object for `add_invoice`, signed by a throwaway key:
/// `add_invoice` records the payment state; the signature is not
/// re-verified there. The hsmd invoice path itself is exercised on the
/// payee via `Node::sign_bolt11_invoice` (F-Q4-2's subject).
fn throwaway_signed_invoice(raw: RawBolt11Invoice) -> Invoice {
    let secp_ctx = Secp256k1::signing_only();
    let sk = SecretKey::from_slice(&[42u8; 32]).unwrap();
    let message = Message::from_digest(raw.signable_hash());
    let sig = secp_ctx.sign_ecdsa_recoverable(&message, &sk);
    let signed = raw.sign::<_, ()>(|_| Ok(sig)).unwrap();
    Invoice::try_from(signed).unwrap()
}

/// Snapshot the NodeState fields the rails compare.
fn state_snapshot(
    node: &Arc<Node>,
) -> (
    std::collections::BTreeMap<Vec<u8>, String>,
    u64,
    std::collections::BTreeMap<Vec<u8>, String>,
    std::collections::BTreeMap<Vec<u8>, String>,
) {
    let state = node.get_state();
    let payments = state
        .payments
        .iter()
        .map(|(h, p)| (h.0.to_vec(), format!("{:?}", p)))
        .collect();
    let invoices = state
        .invoices
        .iter()
        .map(|(h, p)| (h.0.to_vec(), format!("{:?}", p)))
        .collect();
    let issued = state
        .issued_invoices
        .iter()
        .map(|(h, p)| (h.0.to_vec(), format!("{:?}", p)))
        .collect();
    (payments, state.excess_amount, invoices, issued)
}

/// Crash-faithful restore: read the persister entries as the process died
/// and left them — no `persist_all`.
fn crash_restore(
    persister: &Arc<KVVPersister<MemoryKVVStore, JsonFormat>>,
    services: NodeServices,
    seed: &'static str,
) -> Arc<Node> {
    let entries = persister.get_nodes().expect("persisted nodes");
    let (nid, entry) = entries.into_iter().next().expect("one node entry");
    Node::restore_node(&nid, entry, seed.as_bytes(), services).expect("restore_node")
}

/// The production handler-build transaction (vls-protocol-signer
/// handler.rs:353-358): create the node, then persist its entry + initial
/// state. This is the only NodeState write a fresh signer makes; after
/// it, the persisted state moves only through the request paths.
fn fresh_node(
    config: lightning_signer::node::NodeConfig,
    seed: &'static str,
    services: NodeServices,
) -> Arc<Node> {
    let node = Arc::new(Node::new(config, seed.as_bytes(), vec![], services));
    // The exact fresh-node sequence of HandlerBuilder::build
    // (vls-protocol-signer handler.rs:354-363): allowlist entry, node entry
    // + initial state, initial tracker. After this transaction, the
    // persisted state moves only through the request paths.
    node.add_allowlist(&vec![]).expect("allowlist");
    node.get_persister()
        .new_node(&node.get_id(), &TEST_NODE_CONFIG, &*node.get_state())
        .expect("new_node");
    node.get_persister()
        .new_tracker(&node.get_id(), &node.get_tracker())
        .expect("new_chain_tracker");
    node
}

#[test]
fn issued_invoice_record_survives_restart_after_the_reply() {
    let (persister, services) = kvv_services([1u8; 16]);
    let node = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], services.clone());

    let preimage = PaymentPreimage([7u8; 32]);
    let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
    let raw = build_raw_bolt11(&hash, 20_000_000);

    // The hsmd invoice path — the live SignInvoice arm. It answers with a
    // signature and records the issued invoice in memory.
    node.sign_bolt11_invoice(raw).expect("hsmd invoice sign");
    let (live_payments, live_excess, live_invoices, live_issued) = state_snapshot(&node);
    assert_eq!(
        live_issued.len(),
        1,
        "fixture: the hsmd path must have recorded the issued invoice in memory"
    );

    // The signer dies right after the reply. Restore from the persisted
    // entries only.
    drop(node);
    let node2 = crash_restore(&persister, services, TEST_SEED[1]);
    let (r_payments, r_excess, r_invoices, r_issued) = state_snapshot(&node2);

    assert_eq!(
        r_issued, live_issued,
        "F-Q4-2: the issued-invoice record must survive the restart that follows \
         the signature reply (the model carries issued_invoices; the hsmd path \
         never persists them)"
    );
    assert_eq!(r_payments, live_payments);
    assert_eq!(r_excess, live_excess);
    assert_eq!(r_invoices, live_invoices);
}

#[test]
fn routed_payments_survive_restart_between_sign_and_replay() {
    let (persister, node_services) = kvv_services_router([2u8; 16]);
    let (persister1, node1_services) = kvv_services([3u8; 16]);
    let node = fresh_node(TEST_NODE_CONFIG, TEST_SEED[0], node_services.clone());
    let node1 = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], node1_services.clone());

    // node pays a 20_000 sat invoice issued by node1 (the revoke_holder flow).
    let preimage = PaymentPreimage([7u8; 32]);
    let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
    let raw = build_raw_bolt11(&hash, 20_000_000);

    // The payee's hsmd path (records the issued invoice in memory).
    node1.sign_bolt11_invoice(raw.clone()).expect("hsmd invoice sign");
    let (n1_p0, _n1_e0, _n1_i0, node1_live_issued) = state_snapshot(&node1);
    assert_eq!(node1_live_issued.len(), 1, "fixture: hsmd path recorded the invoice");
    drop(n1_p0);

    // The router registers the invoice (persisted by add_invoice).
    let invoice = throwaway_signed_invoice(raw);
    node.add_invoice(invoice).expect("add invoice");

    // Channels on the real persisters (setup_channel persists stub -> ready
    // and the tracker).
    let (id, _) = node.new_channel_with_random_id(&node).expect("new channel");
    let (id1, _) = node1.new_channel_with_random_id(&node1).expect("new channel");
    let points = node
        .get_channel(&id)
        .unwrap()
        .lock()
        .unwrap()
        .get_channel_basepoints();
    let points1 = node1
        .get_channel(&id1)
        .unwrap()
        .lock()
        .unwrap()
        .get_channel_basepoints();
    let path = DerivationPath::master();
    let mut chan = node
        .setup_channel(id, None, make_test_channel_setup_with_points(true, points1), &path)
        .expect("setup channel");
    let mut chan1 = node1
        .setup_channel(id1, None, make_test_channel_setup_with_points(false, points), &path)
        .expect("setup channel");

    // The initial (no-HTLC) exchange through the real signing paths.
    next_state(&mut chan, &mut chan1, 0, 2_999_000, 0, vec![], vec![]);

    // Commitment 1 carries the offered HTLC (the router pays): the payee
    // signs its counterparty commitment (A1: apply_payments on node1), the
    // router validates its holder commitment (A3) and revokes (A4:
    // apply_payments on node).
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
        .expect("payee signs commitment 1");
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
    .expect("router validates holder commitment 1");
    chan.revoke_previous_holder_commitment(1).expect("router revokes");

    let (live_payments, live_excess, live_invoices, live_issued) = state_snapshot(&node);
    let (p1, _e1, _i1, _is1) = state_snapshot(&node1);
    assert!(
        live_payments.contains_key(&hash.0.to_vec()) || p1.contains_key(&hash.0.to_vec()),
        "fixture: the flow must have applied the routed payment on at least one side"
    );

    // The signer dies after the last reply. Crash-faithful restores.
    drop(chan);
    drop(chan1);
    drop(node);
    drop(node1);
    let node2 = crash_restore(&persister, node_services, TEST_SEED[0]);
    let node1r = crash_restore(&persister1, node1_services, TEST_SEED[1]);

    let (r_payments, r_excess, r_invoices, r_issued) = state_snapshot(&node2);
    let (rp1, re1, ri1, ris1) = state_snapshot(&node1r);
    let rp1_raw = node1r.get_state().payments.clone();

    assert_eq!(
        r_payments, live_payments,
        "F-Q4-1: the router's routed-payment ledger must survive the restart \
         (today it cannot: NodeStateEntry has no payments field)"
    );
    assert_eq!(
        r_excess, live_excess,
        "F-Q4-1: the excess register must survive the restart"
    );
    assert_eq!(r_invoices, live_invoices);
    assert_eq!(r_issued, live_issued);
    assert_eq!(re1, _e1);
    assert_eq!(ri1, _i1);
    assert_eq!(
        ris1, node1_live_issued,
        "F-Q4-2: the payee's issued-invoice record must survive the restart"
    );
    // F-Q4-4 (classified, not silenced): the live signing paths compute
    // their payment summaries BEFORE the commitment slots advance, so a
    // hash that only the post-advance slots reference gets no live entry —
    // while the restore-time reconstruction (`Channel::restore_payments`)
    // sees the advanced slots and records it as a zero-sum in-flight
    // entry. The restored state is the live state's next step (the next
    // live signing path converges to it); it is asserted here as a
    // precisely-bounded superset: no summed entry may differ, and every
    // restored-extra entry must be zero-sum and preimage-less (behaviorally
    // inert: apply/validate read absolute sums, and a zero-sum entry cannot
    // change a refusal).
    for (hash, live_payment) in p1.iter() {
        let restored_payment = rp1.get(hash)
            .unwrap_or_else(|| panic!("F-Q4-4: a live payment entry must survive the restart: {hash:?}"));
        assert_eq!(
            restored_payment, live_payment,
            "F-Q4-1: summed payment entries must survive the restart exactly"
        );
    }
    for (hash, restored_payment) in rp1_raw.iter() {
        if p1.contains_key(&hash.0.to_vec()) {
            continue;
        }
        assert!(
            restored_payment.incoming.values().all(|v| *v == 0)
                && restored_payment.outgoing.values().all(|v| *v == 0)
                && restored_payment.preimage.is_none(),
            "F-Q4-4: restored-extra entries must be zero-sum in-flight records: {hash:?} -> {restored_payment:?}"
        );
    }
}

/// Restart + replay: the SAME requests, re-presented to the restored
/// signer after a crash-faithful restart, must get the same answers as
/// the live signer gives its own retransmits, and must not advance the
/// state. The retransmit window is BOLT #2's re-presentation of the last
/// commitment (num == next-1) and the non-advance revoke branch.
#[test]
fn replay_after_restart_gives_the_same_answers_and_does_not_advance_state() {
    let (persister, node_services) = kvv_services_router([5u8; 16]);
    let (persister1, node1_services) = kvv_services([6u8; 16]);
    let node = fresh_node(TEST_NODE_CONFIG, TEST_SEED[0], node_services.clone());
    let node1 = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], node1_services.clone());

    // The payment flow, mirroring the F-Q4-1 rail (router pays 20_000 sat
    // to the payee's invoice, through commitment 1).
    let preimage = PaymentPreimage([9u8; 32]);
    let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
    let raw = build_raw_bolt11(&hash, 20_000_000);
    node1.sign_bolt11_invoice(raw.clone()).expect("hsmd invoice sign");
    let invoice = throwaway_signed_invoice(raw);
    node.add_invoice(invoice).expect("add invoice");

    let (id, _) = node.new_channel_with_random_id(&node).expect("new channel");
    let (id1, _) = node1.new_channel_with_random_id(&node1).expect("new channel");
    let points =
        node.get_channel(&id).unwrap().lock().unwrap().get_channel_basepoints();
    let points1 = node1
        .get_channel(&id1)
        .unwrap()
        .lock()
        .unwrap()
        .get_channel_basepoints();
    let path = DerivationPath::master();
    let mut chan = node
        .setup_channel(id.clone(), None, make_test_channel_setup_with_points(true, points1), &path)
        .expect("setup channel");
    let mut chan1 = node1
        .setup_channel(id1.clone(), None, make_test_channel_setup_with_points(false, points), &path)
        .expect("setup channel");
    next_state(&mut chan, &mut chan1, 0, 2_999_000, 0, vec![], vec![]);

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
        .expect("payee signs commitment 1");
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
    .expect("router validates holder commitment 1");
    chan.revoke_previous_holder_commitment(1).expect("router revokes");

    // The LIVE signer's answers to the retransmits (the clones are the
    // live signer state; the node's channel slots hold only the setup-time
    // state in this fixture — the production slot is mutated in place,
    // which the persisted entries reflect either way).
    let live_replay = (
        chan1
            .sign_counterparty_commitment_tx_phase2(
                chan1.setup.funding_outpoint,
                &point,
                1,
                0,
                0,
                2_979_000,
                vec![make_htlc(hash, 20_000, 1000)],
                vec![],
            ),
        chan.revoke_previous_holder_commitment(1),
    );
    let live_nums = (
        chan.enforcement_state.next_holder_commit_num,
        chan1.enforcement_state.next_counterparty_commit_num,
    );

    // Crash-faithful restore of both signers.
    drop(chan);
    drop(chan1);
    drop(node);
    drop(node1);
    let node2 = crash_restore(&persister, node_services, TEST_SEED[0]);
    let node1r = crash_restore(&persister1, node1_services, TEST_SEED[1]);

    // The restored signer answers the same retransmits.
    let restored_replay = node1r.with_channel(&id1, |chan1r| {
        let sig = chan1r.sign_counterparty_commitment_tx_phase2(
            chan1r.setup.funding_outpoint,
            &point,
            1,
            0,
            0,
            2_979_000,
            vec![make_htlc(hash, 20_000, 1000)],
            vec![],
        );
        let nums = chan1r.enforcement_state.next_counterparty_commit_num;
        Ok((sig, nums))
    });
    let restored_router_replay = node2.with_channel(&id, |chanr| {
        let rev = chanr.revoke_previous_holder_commitment(1);
        let nums = chanr.enforcement_state.next_holder_commit_num;
        Ok((rev, nums))
    });

    // Same answers.
    match (&live_replay.0, &restored_replay.as_ref().unwrap().0) {
        (Ok((ls, lhs)), Ok((rs, rhs))) => {
            assert_eq!(ls, rs, "the re-presented commitment signature must be identical after the restart");
            assert_eq!(lhs, rhs, "the re-presented HTLC signatures must be identical after the restart");
        }
        (Err(le), Err(re)) => assert_eq!(
            le.message(),
            re.message(),
            "the re-presented commitment must be refused the same way after the restart"
        ),
        (l, r) => panic!("F-Q4-5: the restored signer answered differently from the live signer: live={l:?} restored={r:?}"),
    }
    match (&live_replay.1, &restored_router_replay.as_ref().unwrap().0) {
        (Ok(l), Ok(r)) => assert_eq!(l, r, "the re-presented revocation must return the same (point, secret) after the restart"),
        (Err(le), Err(re)) => assert_eq!(le.message(), re.message(), "the re-presented revocation must be refused the same way after the restart"),
        (l, r) => panic!("F-Q4-5: the restored signer answered differently on the revoke: live={l:?} restored={r:?}"),
    }

    // And the state must not have advanced.
    let restored_nums = (
        restored_router_replay.as_ref().unwrap().1,
        restored_replay.as_ref().unwrap().1,
    );
    assert_eq!(
        live_nums, restored_nums,
        "a replayed request must not advance the restored signer's state"
    );
}

/// Entries as earlier commits wrote them — no `payments`, no
/// `excess_amount` fields — must still load and restore (the M3 migration
/// shape: a stable-baseline signer's datadir restored against the
/// candidate). For such entries the ledger is rebuilt from the channel
/// state by `Channel::restore_payments`, as it was before the Q4 change.
#[test]
fn entries_from_before_the_ledger_was_persisted_still_restore() {
    use lightning_signer::node::RoutedPayment;
    use lightning_signer::persist::model::NodeEntry;
    use vls_persist::model::NodeStateEntry;

    let (_persister, services) = kvv_services([4u8; 16]);
    let node = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], services.clone());

    // The current entry, stripped back to the pre-Q4 shape.
    let guard = node.get_state();
    let entry = NodeStateEntry::from(&*guard);
    drop(guard);
    let mut json = serde_json::to_value(&entry).unwrap();
    let obj = json.as_object_mut().unwrap();
    assert!(
        obj.remove("payments").is_some(),
        "fixture: the current model writes a payments field"
    );
    assert!(
        obj.remove("excess_amount").is_some(),
        "fixture: the current model writes an excess_amount field"
    );
    let old_entry: NodeStateEntry = serde_json::from_value(json)
        .expect("an entry written before the ledger was persisted must still deserialize (serde defaults)");
    assert!(old_entry.payments.is_empty());
    assert_eq!(old_entry.excess_amount, 0);

    // Restore through the production pipeline (the conversion kvv.rs
    // get_nodes performs).
    let empty_ledger: Vec<(Vec<u8>, RoutedPayment)> = vec![];
    let state = lightning_signer::node::NodeState::restore(
        old_entry.invoices,
        old_entry.issued_invoices,
        empty_ledger,
        old_entry.preimages,
        old_entry.excess_amount,
        old_entry.velocity_control.into(),
        old_entry.fee_velocity_control.into(),
        old_entry.dbid_high_water_mark,
        vec![],
    )
    .expect("restore from a pre-Q4 entry");
    let node_entry = NodeEntry {
        key_derivation_style: TEST_NODE_CONFIG.key_derivation_style as u8,
        network: TEST_NODE_CONFIG.network.to_string(),
        state,
    };
    let restored = Node::restore_node(&node.get_id(), node_entry, TEST_SEED[1].as_bytes(), services)
        .expect("restore from a pre-Q4 entry");
    let (_r_payments, r_excess, _r_invoices, _r_issued) = state_snapshot(&restored);
    assert_eq!(
        r_excess, 0,
        "pre-Q4 entries carry no excess register; restore keeps the pre-Q4 value (0)"
    );
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Corrupted persisted entries must be REFUSED — `get_nodes` returns Err —
/// never panic, and never fall back to an empty signer state. Structural
/// corruption (invalid JSON) is caught by the deserializer; semantic
/// corruption (valid JSON, wrong key length) is caught by the restore
/// path, which now returns Err instead of panicking (Q4, Ops #183).
/// vlsd's handler build maps the Err to a startup failure — a corrupted
/// datadir can never come up as an empty signer.
#[test]
fn corrupted_entries_are_refused_never_reset_to_empty() {
    use vls_persist::kvv::KVVStore;

    let (persister, services) = kvv_services([7u8; 16]);
    let node = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], services.clone());
    let node_id = node.get_id();
    let state_key = format!("node/state/{}", hex_encode(&node_id.serialize()));
    drop(node);

    // Control: the honest store round-trips.
    let good = persister.get(&state_key).expect("control read").expect("state present");
    assert!(!good.1.is_empty(), "fixture: the state value must be non-empty");
    assert!(persister.get_nodes().is_ok(), "fixture: the honest store must load");

    // Structural corruption: a truncated (non-empty, invalid) JSON value.
    let truncated: Vec<u8> = good.1[..good.1.len() / 2].to_vec();
    persister.put(&state_key, truncated).expect("write truncated");
    assert!(
        persister.get_nodes().is_err(),
        "a truncated node-state entry must be refused (Err), not silently accepted"
    );

    // Structural corruption: a wrong-shaped JSON value.
    persister.put(&state_key, b"[1,2,3]".to_vec()).expect("write wrong shape");
    assert!(
        persister.get_nodes().is_err(),
        "a wrong-shaped node-state entry must be refused (Err)"
    );

    // Structural corruption: a byte flipped to break the JSON.
    let mut flipped = good.1.clone();
    flipped[0] = b'x';
    persister.put(&state_key, flipped).expect("write flipped");
    assert!(
        persister.get_nodes().is_err(),
        "a byte-flipped node-state entry must be refused (Err)"
    );

    // Semantic corruption: valid JSON, an invoice key of the wrong length.
    // This must reach the restore path's explicit refusal, not a panic and
    // not an empty state. Built surgically from the real entry so the
    // value stays a valid PaymentState and only the KEY is corrupted.
    let invoice = throwaway_signed_invoice(build_raw_bolt11(
        &PaymentHash(sha256::Hash::hash(&[11u8; 32]).to_byte_array()),
        20_000_000,
    ));
    let node2 = fresh_node(TEST_NODE_CONFIG, TEST_SEED[1], services.clone());
    node2.add_invoice(invoice).expect("fixture: add invoice");
    let guard = node2.get_state();
    let entry = vls_persist::model::NodeStateEntry::from(&*guard);
    drop(guard);
    let mut json = serde_json::to_value(&entry).unwrap();
    assert_eq!(json["invoices"].as_array().unwrap().len(), 1, "fixture: one invoice");
    json["invoices"][0][0] = serde_json::Value::String("aabb".to_string()); // 2 bytes
    let short_key_state = serde_json::to_vec(&json).unwrap();
    persister.put(&state_key, short_key_state).expect("write semantic");
    let res = persister.get_nodes();
    assert!(
        res.is_err(),
        "a semantically corrupted node-state entry (short key) must be refused (Err)"
    );
    match &res {
        Err(e) => assert!(
            e.to_string().contains("32 byte PaymentHash"),
            "the refusal must be the restore path's explicit key-length refusal, got: {e}"
        ),
        Ok(_) => unreachable!(),
    }

    // A node entry whose NETWORK is garbage must also refuse (restore_node).
    let entry_key = format!("node/entry/{}", hex_encode(&node_id.serialize()));
    let bad_network = r#"{"key_derivation_style":0,"network":"not-a-network"}"#;
    persister.put(&entry_key, bad_network.as_bytes().to_vec()).expect("write bad network");
    assert!(
        persister.get_nodes().is_err(),
        "a node entry with a garbage network must be refused (Err)"
    );
}

// ---------------------------------------------------------------------------
// Q4 §D — BackupPersister on the live store shape (Ops #183).
//
// The module's own unit tests (vls-persist/src/backup_persister.rs) exercise
// the composite against an in-memory TestPersister whose `recovery_required`
// returns true when empty. The production datadir adapter (`KVVPersister`
// over the redb store vlsd opens under the signer datadir — vlsd
// signer.rs:190/194) never overrode `recovery_required`, so the trait
// default (`false`) applied and the composite could never enter recovery
// with the live store shape. Rail 1 encodes that gap RED-first; the fix
// (F-Q4-6) overrides `recovery_required` on KVVPersister.
//
// F-Q4-6b (classified, owner-gated): with recovery_required honest, the
// composite's write gating (`main_is_ready`) routes a FRESH signer's
// writes to the backup only until the first restore-sync — a fresh main
// is indistinguishable from a lost main. Coherent with the documented
// "prevent writes while main requires recovery" design, degenerate for
// fresh setups (a backup loss in the first process's window loses
// everything, and main never sees the first process's writes). Rail 2
// encodes the actual behavior; no production wiring of BackupPersister
// exists in this tree (grep: definition + unit tests only), so this is a
// latent design note, not a live-signer defect.
//
// Every phase boundary DROPS the node and the composite and REOPENS the
// datadirs from their paths: each phase reads exactly what the previous
// phase left on disk — the same crash-faithful rule as the rails above
// (redb allows one open handle per datadir per process).
// ---------------------------------------------------------------------------

mod backup_rails {
    use super::*;
    use std::path::Path;
    use tempfile::TempDir;
    use vls_persist::backup_persister::BackupPersister;
    use vls_persist::kvv::redb::RedbKVVStore;
    use vls_persist::kvv::transactional::TransactionalKVVStore;
    use vls_persist::kvv::KVVStore;

    type DatadirStore = TransactionalKVVStore<RedbKVVStore>;
    type DatadirPersister = KVVPersister<DatadirStore, JsonFormat>;
    type DatadirComposite = BackupPersister<DatadirPersister, DatadirPersister>;

    /// The live vlsd shape (signer.rs:190): a transactional commit-log over
    /// the redb datadir store.
    fn datadir_persister(dir: &Path) -> DatadirPersister {
        KVVPersister(TransactionalKVVStore::new(RedbKVVStore::new(dir)), JsonFormat)
    }

    fn composite_services(
        main: DatadirPersister,
        backup: DatadirPersister,
    ) -> (Arc<DatadirComposite>, NodeServices) {
        let composite = Arc::new(DatadirComposite::new(main, backup));
        let services = NodeServices {
            validator_factory: Arc::new(SimpleValidatorFactory::new()),
            starting_time_factory: make_genesis_starting_time_factory(bitcoin::Network::Testnet),
            persister: composite.clone() as Arc<dyn Persist>,
            clock: Arc::new(StandardClock()),
            trusted_oracle_pubkeys: vec![],
        };
        (composite, services)
    }

    /// The handler-build sequence of `fresh_node`, against the composite:
    /// allowlist, node entry + initial state, initial tracker. With the
    /// F-Q4-6 fix in place, a FRESH composite (empty main datadir) routes
    /// these writes to the backup only — `main_is_ready()` is false while
    /// the empty main requires recovery, and nothing calls
    /// `on_initial_restore` in the first process (F-Q4-6b, see rail 2).
    /// main is filled by the restore-sync on the next start.
    fn composite_fresh_node(services: NodeServices) -> Arc<Node> {
        let node =
            Arc::new(Node::new(TEST_NODE_CONFIG, TEST_SEED[1].as_bytes(), vec![], services));
        node.add_allowlist(&vec![]).expect("allowlist");
        node.get_persister()
            .new_node(&node.get_id(), &TEST_NODE_CONFIG, &*node.get_state())
            .expect("new_node");
        node.get_persister()
            .new_tracker(&node.get_id(), &node.get_tracker())
            .expect("new_chain_tracker");
        node
    }

    fn apply_persisted_mutations(node: &Arc<Node>, preimage_byte: u8) {
        let preimage = PaymentPreimage([preimage_byte; 32]);
        let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
        let raw = build_raw_bolt11(&hash, 20_000_000);
        // add_invoice persists (its own assertion); the hsmd invoice path
        // persists the issued invoice before its reply (F-Q4-2's fix).
        node.add_invoice(throwaway_signed_invoice(raw.clone())).expect("add invoice");
        node.sign_bolt11_invoice(raw).expect("hsmd invoice sign");
    }

    /// Rail 1 — the recovery leg: with the main datadir LOST (a fresh empty
    /// datadir in its place), the composite must recover the node from the
    /// backup datadir, and the restore-sync (`restore_node` →
    /// `maybe_sync_persister`, on `on_initial_restore`) must repopulate the
    /// new main datadir.
    ///
    /// RED first (2026-12-26): with the live store shape this failed in the
    /// read route — `KVVPersister` never overrode `recovery_required`, the
    /// trait default kept `main_is_ready()` true, and the empty main datadir
    /// was served (no node entry) instead of the backup.
    #[test]
    fn backup_persister_recovers_the_node_from_the_backup_datadir() {
        let main_dir = TempDir::new().expect("main datadir");
        let backup_dir = TempDir::new().expect("backup datadir");

        // Phase 1 — normal life on (main, backup).
        let (composite, services) = composite_services(
            datadir_persister(main_dir.path()),
            datadir_persister(backup_dir.path()),
        );
        let node = composite_fresh_node(services);
        apply_persisted_mutations(&node, 11);
        let live = state_snapshot(&node);
        drop(node);
        drop(composite);

        // Phase 2 — the main datadir is lost; only the backup survives.
        let lost_main_dir = TempDir::new().expect("fresh (lost) main datadir");
        let (composite, services) = composite_services(
            datadir_persister(lost_main_dir.path()),
            datadir_persister(backup_dir.path()),
        );
        let entries = composite
            .get_nodes()
            .expect("the composite must serve the backup datadir when the main is lost");
        let (nid, entry) = entries.into_iter().next().expect(
            "F-Q4-6: the composite must route reads to the backup when the main datadir \
             is empty — the empty main was served instead",
        );
        let node = Node::restore_node(&nid, entry, TEST_SEED[1].as_bytes(), services)
            .expect("restore_node from the backup datadir");
        let restored = state_snapshot(&node);
        drop(node);
        drop(composite);

        assert_eq!(
            restored, live,
            "the backup-datadir recovery must carry the whole NodeState (ledger, \
             excess, invoices, issued invoices)"
        );

        // Phase 3 — the restore-sync must have repopulated the new main
        // datadir (read at rest, after the restored process is gone).
        let main_p = datadir_persister(lost_main_dir.path());
        let entries = main_p.get_nodes().expect("read the recovered main datadir");
        assert_eq!(
            entries.len(),
            1,
            "the restore-sync must have written the node entry to the recovered \
             main datadir"
        );
    }

    /// Rail 2 — the fresh-start routing, the recovery convergence, and the
    /// heal:
    ///
    /// 1. a fresh composite (both datadirs empty) routes its writes to the
    ///    BACKUP only: `main_is_ready()` is false while the empty main
    ///    "requires recovery", and nothing calls `on_initial_restore` in
    ///    the first process (F-Q4-6b — the shipped design's fresh-start
    ///    consequence, owner-gated classification: a backup loss in this
    ///    window loses everything, because main has nothing);
    /// 2. the restart recovers from the backup and the restore-sync fills
    ///    main;
    /// 3. from then on reads serve main, a wiped backup does not mask it,
    ///    and the next restore-sync heals the backup.
    ///
    /// Guard rail: the post-restore legs are GREEN before and after the
    /// F-Q4-6 fix. The heal assertion REDs if the restore-sync is skipped
    /// (mutation-checked by making `on_initial_restore` return false).
    #[test]
    fn backup_persister_fresh_start_routes_to_backup_then_converges_on_the_restore() {
        let main_dir = TempDir::new().expect("main datadir");
        let backup_dir = TempDir::new().expect("backup datadir");

        // Phase 1 — a fresh signer on (empty main, empty backup).
        let (composite, services) = composite_services(
            datadir_persister(main_dir.path()),
            datadir_persister(backup_dir.path()),
        );
        let node = composite_fresh_node(services);
        apply_persisted_mutations(&node, 12);
        let live = state_snapshot(&node);
        drop(node);
        drop(composite);

        // Phase 2 — the fresh-start write routing, read at rest: the first
        // process's writes reached the BACKUP; main is still empty.
        {
            let main_p = datadir_persister(main_dir.path());
            let backup_p = datadir_persister(backup_dir.path());
            assert!(
                main_p.get_nodes().expect("read main").is_empty(),
                "F-Q4-6b: a fresh composite writes to the backup only until the \
                 first restore-sync — main must be empty after the first process"
            );
            assert_eq!(
                backup_p.get_nodes().expect("read backup").len(),
                1,
                "the first process's state must have reached the backup datadir"
            );
        }

        // Phase 3 — the restart: main is empty, so the composite recovers
        // from the backup, and the restore-sync fills main.
        let (composite, services) = composite_services(
            datadir_persister(main_dir.path()),
            datadir_persister(backup_dir.path()),
        );
        let entries = composite
            .get_nodes()
            .expect("the composite must serve the backup while main is empty");
        let (nid, entry) = entries
            .into_iter()
            .next()
            .expect("the backup datadir holds the first process's node entry");
        let node = Node::restore_node(&nid, entry, TEST_SEED[1].as_bytes(), services)
            .expect("restore_node from the backup datadir");
        assert_eq!(state_snapshot(&node), live, "the recovery must carry the whole NodeState");
        drop(node);
        drop(composite);

        // Phase 4 — main is populated by the restore-sync (read at rest).
        {
            let main_p = datadir_persister(main_dir.path());
            assert_eq!(
                main_p.get_nodes().expect("read the recovered main").len(),
                1,
                "the restore-sync must have filled the main datadir"
            );
        }

        // Phase 5 — the backup datadir is wiped at rest (process dead).
        datadir_persister(backup_dir.path())
            .clear_database()
            .expect("wipe the backup datadir at rest");

        // Phase 6 — restart over (main, wiped backup): reads must serve
        // main; the empty backup must not mask it.
        let (composite, services) = composite_services(
            datadir_persister(main_dir.path()),
            datadir_persister(backup_dir.path()),
        );
        let entries = composite.get_nodes().expect("the composite must serve main");
        let (nid, entry) = entries
            .into_iter()
            .next()
            .expect("main holds the node entry — an empty backup must not mask it");
        let node = Node::restore_node(&nid, entry, TEST_SEED[1].as_bytes(), services)
            .expect("restore_node from main over the wiped backup");
        assert_eq!(state_snapshot(&node), live, "the restore must serve main's fresh state");
        drop(node);
        drop(composite);

        // Phase 7 — the restore-sync must have healed the backup datadir
        // (read at rest, after the restored process is gone).
        let backup_p = datadir_persister(backup_dir.path());
        assert_eq!(
            backup_p.get_nodes().expect("read the healed backup").len(),
            1,
            "the restore-sync must have written the node entry back to the \
             backup datadir (on_initial_restore -> maybe_sync_persister)"
        );
    }
}
