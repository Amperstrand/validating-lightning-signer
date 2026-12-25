//! F-5 rails: the checked close-signing path and the lock-time clobber.
//!
//! Root cause (campaign #261, 2026-12-22): in the aggravated
//! asymmetric-lock force-close, the host closes with the new era's
//! validated commitment 0 — but the fork's lock-time logic ("Fix #14
//! revised") OVERWROTE `current_holder_commit_info` with a synthesized
//! feerate-0 baseline (`to_holder = channel_value − push`), so the
//! unilateral close recomposed a DIFFERENT transaction than the host's
//! and bitcoind rejected the witness. The stock hsmd signs the host's
//! tx statelessly and never notices. Two fixes, both railed here:
//!
//! 1. the lock keeps a current holder commitment that is tagged with
//!    the current funding (the validated new-era commitment) instead of
//!    clobbering it with the baseline;
//! 2. the checked close (`sign_holder_commitment_tx_phase2_checked`)
//!    signs only a recomposition of its own closable holder commitments,
//!    preferring the one whose recomposition MATCHES the host's transaction.
//!    When none matches it still never signs the host's transaction: it
//!    signs its own recomposition of the CLAIMED number's closable
//!    commitment and logs a loud typed warning
//!    (`policy-commitment-close-tx-mismatch`) naming the divergence.
//!    It does not refuse: CLN's hsmd client has no error path for
//!    `sign_commitment_tx` — a non-signature reply is `fatal()`
//!    (`lightningd/peer_control.c`, `sign_last_tx`), which would kill the
//!    node at the moment it is closing. The host's broadcast of a
//!    transaction that is not ours simply fails; no funds are at risk.
//!
//! Rails (campaign doctrine — both rails):
//! - must-accept (the aggravated shape, RED before fix 1): after the
//!   splice exchange + activation + lock, the host's commitment-0 tx
//!   signs.
//! - must-accept: a stale/garbage claimed number with the CURRENT
//!   commitment's txid signs the matching commitment.
//! - must-not-sign-the-host's-tx: a bogus txid yields a signature over the
//!   signer's OWN commitment (verified against its sighash) plus the
//!   warning — never a signature over the bogus transaction.

use crate::channel::{Channel, ChannelBase};
use crate::node::SpendType;
use lightning::ln::chan_utils::make_funding_redeemscript;
use bitcoin::hashes::Hash;
use crate::util::test_utils::*;

/// Open a channel through the node-stored path and validate era-A's
/// initial commitment 0 WITHOUT activating it (the live shape: CLN's
/// openingd validates the initial commitment and no revoke/activation
/// precedes the splice, so next_holder_commit_num stays 0 with the
/// pending slot occupied).
fn open_with_era_a_pending(node_ctx: &TestNodeContext, chan_ctx: &mut TestChannelContext) {
    let channel_id = chan_ctx.channel_id.clone();
    let mut commit_tx_ctx = channel_initial_holder_commitment(node_ctx, chan_ctx);
    let (csig, hsigs) =
        counterparty_sign_holder_commitment(node_ctx, chan_ctx, &mut commit_tx_ctx);
    node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            chan.validate_holder_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                0,
                0,
                chan.setup.channel_value_sat - 1000,
                0,
                vec![],
                vec![],
                &csig,
                &hsigs,
            )
        })
        .expect("validate era-A initial #0 (pending, not activated)");
}

/// Splice to a new funding, exchange + activate the new era's commitment
/// 0 (the live sequence: SetupChannel, SignRemote #0, Validate #0,
/// SignSpliceTx, LockOutpoint), then LOCK. Returns the recomposed txid
/// of the real new-era commitment 0 as the honest host's claim.
fn splice_activate_and_lock(
    node_ctx: &TestNodeContext,
    chan_ctx: &mut TestChannelContext,
) -> bitcoin::Txid {
    let channel_id = chan_ctx.channel_id.clone();
    let old_setup = chan_ctx.setup.clone();
    let mut tx_ctx = TestFundingTxContext::new();
    tx_ctx.inputs.push(bitcoin::TxIn {
        previous_output: old_setup.funding_outpoint,
        script_sig: bitcoin::ScriptBuf::new(),
        sequence: bitcoin::Sequence::MAX,
        witness: bitcoin::Witness::default(),
    });
    chan_ctx.setup.channel_value_sat += 95_450;
    // The host's reported push_value IS the fundee's full post-splice
    // balance (CLN v26.12 4d659752d convention) — the reported-entitlement
    // policy bounds the first new-era commitment by it.
    chan_ctx.setup.push_value_msat = 50_000 * 1000;
    let vout =
        tx_ctx.add_channel_outpoint(node_ctx, chan_ctx, chan_ctx.setup.channel_value_sat);
    let splice_tx = tx_ctx.to_tx();
    assert!(
        funding_tx_setup_channel(node_ctx, chan_ctx, &splice_tx, vout).is_none(),
        "splice accepted"
    );

    // The new era's commitment 0 (feerate 3755, fundee gets 50k).
    let cv = chan_ctx.setup.channel_value_sat;
    let mut ctx = channel_commitment(node_ctx, chan_ctx, 0, 3755, cv - 3755 - 50_000, 50_000, vec![], vec![]);
    let (sig, htlc_sigs) = counterparty_sign_holder_commitment(node_ctx, chan_ctx, &mut ctx);
    node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            chan.validate_holder_commitment_tx_phase2(
                chan.setup.funding_outpoint,
                0,
                3755,
                cv - 3755 - 50_000,
                50_000,
                vec![],
                vec![],
                &sig,
                &htlc_sigs,
            )
        })
        .expect("validate era-B #0 (pending)");
    // Activation (the SignCommitmentTx num-0 path / initial activation).
    node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            chan.activate_initial_commitment()?;
            Ok(())
        })
        .expect("activate era-B #0");

    // The real commitment-0 txid BEFORE the lock (the honest host's tx).
    let real_txid = node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            let tx = chan.get_current_holder_commitment_transaction()?;
            Ok(tx.trust().txid())
        })
        .expect("era-B #0 recomposition");

    // The lock (LockOutpoint → confirm_funding_locked).
    node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            let outpoint = chan.setup.funding_outpoint;
            chan.confirm_funding_locked(&outpoint)?;
            Ok(())
        })
        .expect("lock");

    real_txid
}

#[test]
fn rail_lock_keeps_the_validated_new_era_commitment_and_the_close_signs_it() {
    let node_ctx = test_node_ctx(0);
    let mut chan_ctx = test_chan_ctx(&node_ctx, 1, 1_000_000);
    let channel_id = chan_ctx.channel_id.clone();
    {
        let mut tx_ctx = TestFundingTxContext::new();
        tx_ctx.add_wallet_input(&node_ctx, SpendType::P2wpkh, 1, 3_000_000);
        tx_ctx.add_wallet_output(&node_ctx, SpendType::P2wpkh, 1, 1_999_000);
        let outpoint_ndx = tx_ctx.add_channel_outpoint(&node_ctx, &chan_ctx, 1_000_000);
        let tx = tx_ctx.to_tx();
        funding_tx_setup_channel(&node_ctx, &mut chan_ctx, &tx, outpoint_ndx);
    }
    open_with_era_a_pending(&node_ctx, &mut chan_ctx);
    let real_txid = splice_activate_and_lock(&node_ctx, &mut chan_ctx);

    // After the lock the current holder commitment must STILL recompose
    // to the real new-era commitment (not the synthetic baseline).
    let after_lock_txid = node_ctx
        .node
        .with_channel(&channel_id, |chan| {
            let tx = chan.get_current_holder_commitment_transaction()?;
            Ok(tx.trust().txid())
        })
        .expect("post-lock recomposition");
    assert_eq!(
        after_lock_txid, real_txid,
        "the lock clobbered the validated new-era commitment (F-5)"
    );

    // And the aggravated close signs it.
    let res = node_ctx.node.with_channel(&channel_id, |chan| {
        chan.sign_holder_commitment_tx_phase2_checked(0, &real_txid)
    });
    assert!(
        res.is_ok(),
        "the checked close must sign the new-era commitment, got {:?}",
        res.err().map(|e| e.message().to_string())
    );
}

#[test]
fn rail_checked_close_signs_the_matching_commitment_under_a_stale_claim() {
    let node_ctx = test_node_ctx(0);
    let node1 = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
    let node = &node_ctx.node;
    let (id, _) = node.new_channel_with_random_id(&node).unwrap();
    let (id1, _) = node1.new_channel_with_random_id(&node1).unwrap();
    let points = node.get_channel(&id).unwrap().lock().unwrap().get_channel_basepoints();
    let points1 = node1.get_channel(&id1).unwrap().lock().unwrap().get_channel_basepoints();
    let path = bitcoin::bip32::DerivationPath::master();
    let setup = make_test_channel_setup_with_points(true, points1);
    let mut chan = node.setup_channel(id, None, setup, &path).unwrap();
    let setup1 = make_test_channel_setup_with_points(false, points);
    let mut chan1 = node1.setup_channel(id1, None, setup1, &path).unwrap();
    next_state(&mut chan, &mut chan1, 0, 2_999_000, 0, vec![], vec![]);

    let current_txid = chan
        .get_current_holder_commitment_transaction()
        .expect("current holder commitment transaction")
        .trust()
        .txid();

    let claimed_garbage: u64 = 999;
    let res = chan.sign_holder_commitment_tx_phase2_checked(claimed_garbage, &current_txid);
    assert!(
        res.is_ok(),
        "the checked close must sign the commitment matching the host's tx, got {:?}",
        res.err().map(|e| e.message().to_string())
    );
}

#[test]
fn rail_checked_close_mismatch_signs_the_claimed_commitment_with_a_warning() {
    // A tx matching no closable commitment must NEVER be signed as the
    // host's; the signer signs its own recomposition of the CLAIMED
    // number's closable commitment (the pre-F-5 behavior) — never a
    // hard refusal (CLN's hsmd contract fatal()s on a non-signature
    // reply). Rail: the call succeeds and the signature is over the
    // signer's current commitment, not the bogus host tx.
    let node_ctx = test_node_ctx(0);
    let node1 = init_node(TEST_NODE_CONFIG, TEST_SEED[1]);
    let node = &node_ctx.node;
    let (id, _) = node.new_channel_with_random_id(&node).unwrap();
    let (id1, _) = node1.new_channel_with_random_id(&node1).unwrap();
    let points = node.get_channel(&id).unwrap().lock().unwrap().get_channel_basepoints();
    let points1 = node1.get_channel(&id1).unwrap().lock().unwrap().get_channel_basepoints();
    let path = bitcoin::bip32::DerivationPath::master();
    let setup = make_test_channel_setup_with_points(true, points1);
    let mut chan = node.setup_channel(id, None, setup, &path).unwrap();
    let setup1 = make_test_channel_setup_with_points(false, points);
    let mut chan1 = node1.setup_channel(id1, None, setup1, &path).unwrap();
    next_state(&mut chan, &mut chan1, 0, 2_999_000, 0, vec![], vec![]);

    let current_txid = chan
        .get_current_holder_commitment_transaction()
        .expect("current holder commitment transaction")
        .trust()
        .txid();
    let bogus_txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros());
    assert_ne!(current_txid, bogus_txid);

    // ECDSA nonces are random, so compare the MESSAGE the signature
    // commits to: it must verify against the sighash of the signer's own
    // recomposed current commitment (never the host's bogus tx).
    let checked_sig = chan
        .sign_holder_commitment_tx_phase2_checked(0, &bogus_txid)
        .expect("mismatch signs the claimed commitment (no refusal)");
    let cp = chan.counterparty_pubkeys().funding_pubkey;
    let holder_key = chan.keys.pubkeys(&node_ctx.secp_ctx).funding_pubkey;
    let redeem = make_funding_redeemscript(&holder_key, &cp);
    let value = chan.setup.channel_value_sat;
    let tx = chan
        .get_current_holder_commitment_transaction()
        .expect("current holder commitment transaction")
        .trust()
        .built_transaction()
        .transaction
        .clone();
    let digest = bitcoin::sighash::SighashCache::new(&tx)
        .p2wsh_signature_hash(
            0,
            &redeem,
            bitcoin::Amount::from_sat(value),
            bitcoin::sighash::EcdsaSighashType::All,
        )
        .expect("sighash")
        .to_raw_hash()
        .to_byte_array();
    let sighash = bitcoin::secp256k1::Message::from_digest(digest);
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    secp.verify_ecdsa(&sighash, &checked_sig, &holder_key)
        .expect("the mismatch-path signature must verify against the signer's own commitment");
}
