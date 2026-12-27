#[cfg(test)]
mod tests {
    use lightning::types::payment::PaymentHash;
    use test_log::test;

    use crate::channel::{Channel, ChannelId};
    use crate::node::{Node, RoutedPayment};
    use crate::tx::tx::HTLCInfo2;
    use crate::util::status::{Code, Status};
    use crate::util::test_utils::key::*;
    use crate::util::test_utils::*;

    // Channel-level regression tests for #590: the commitment that introduces an insufficient
    // CLTV delta must be the one rejected, at every signing and validation entry point.

    const INCOMING_CLTV: u32 = 3 << 16;
    // delta 2, below the testnet policy minimum of 6
    const BAD_OUTGOING_CLTV: u32 = INCOMING_CLTV - 2;
    const GOOD_OUTGOING_CLTV: u32 = INCOMING_CLTV - 100;

    const INCOMING_SAT: u64 = 10_100;
    const OUTGOING_SAT: u64 = 10_000;

    // Record an incoming HTLC for `hash` that was already applied on another channel, so the
    // outgoing HTLC added by the commitment under test completes a routed payment.
    fn add_routed_incoming(node: &Node, hash: PaymentHash) {
        let mut payment = RoutedPayment::new();
        payment.apply(&ChannelId::new(&[9; 32]), INCOMING_SAT, 0, Some(INCOMING_CLTV), None);
        node.get_state().payments.insert(hash, payment);
    }

    fn outgoing_htlc(hash: PaymentHash, cltv_expiry: u32) -> Vec<HTLCInfo2> {
        vec![HTLCInfo2 { value_sat: OUTGOING_SAT, payment_hash: hash, cltv_expiry }]
    }

    fn assert_cltv_delta_rejected(res: Result<(), Status>) {
        let err = res.expect_err("commitment with a bad CLTV delta must be rejected");
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert!(
            err.message().contains("CLTV delta 2 is less than minimum 6"),
            "unexpected error: {}",
            err.message()
        );
    }

    // Sign a counterparty commitment that adds our outgoing HTLC, via the tx API or phase 2
    fn sign_counterparty_commitment(outgoing_cltv: u32, phase2: bool) -> Result<(), Status> {
        let (node, channel_id) =
            init_node_and_channel(TEST_NODE_CONFIG, TEST_SEED[1], make_test_channel_setup());
        let hash = PaymentHash([1; 32]);
        add_routed_incoming(&node, hash);

        let remote_per_commitment_point = make_test_pubkey(10);
        // our outgoing HTLC is received by the counterparty
        let offered_htlcs = vec![];
        let received_htlcs = outgoing_htlc(hash, outgoing_cltv);
        let commit_num = 23;
        let feerate_per_kw = 0;
        let to_broadcaster_value_sat = 1_000_000;
        let to_countersignatory_value_sat = 2_999_000 - to_broadcaster_value_sat - OUTGOING_SAT;

        node.with_channel(&channel_id, |chan| {
            chan.enforcement_state
                .set_next_counterparty_commit_num_for_testing(commit_num, make_test_pubkey(0x10));
            chan.enforcement_state.set_next_counterparty_revoke_num_for_testing(commit_num - 1);

            if phase2 {
                // fork-local: the phase 2 entry points are era-aware and take
                // the funding outpoint the commitment spends
                chan.sign_counterparty_commitment_tx_phase2(
                    chan.setup.funding_outpoint,
                    &remote_per_commitment_point,
                    commit_num,
                    feerate_per_kw,
                    to_countersignatory_value_sat,
                    to_broadcaster_value_sat,
                    offered_htlcs.clone(),
                    received_htlcs.clone(),
                )?;
                return Ok(());
            }

            let channel_parameters = chan.make_channel_parameters();
            let parameters = channel_parameters.as_counterparty_broadcastable();
            let mut htlcs = Channel::htlcs_info2_to_oic(&offered_htlcs, &received_htlcs);
            let keys = chan.make_counterparty_tx_keys(&remote_per_commitment_point);
            let redeem_scripts = build_tx_scripts(
                &keys,
                to_broadcaster_value_sat,
                to_countersignatory_value_sat,
                &mut htlcs,
                &parameters,
                &chan.keys.pubkeys(&chan.secp_ctx).funding_pubkey,
                &chan.setup.counterparty_points.funding_pubkey,
            )
            .expect("scripts");
            let commitment_tx = chan.make_counterparty_commitment_tx(
                &remote_per_commitment_point,
                commit_num,
                feerate_per_kw,
                to_countersignatory_value_sat,
                to_broadcaster_value_sat,
                htlcs,
            );
            let trusted_tx = commitment_tx.trust();
            let tx = trusted_tx.built_transaction();
            let output_witscripts: Vec<_> =
                redeem_scripts.iter().map(|s| s.as_bytes().to_vec()).collect();
            chan.sign_counterparty_commitment_tx(
                &tx.transaction,
                &output_witscripts,
                &remote_per_commitment_point,
                commit_num,
                feerate_per_kw,
                offered_htlcs.clone(),
                received_htlcs.clone(),
            )?;
            Ok(())
        })
    }

    // Validate a holder commitment that adds our outgoing HTLC, via the tx API or phase 2
    fn validate_holder_commitment_with_outgoing(
        outgoing_cltv: u32,
        phase2: bool,
    ) -> Result<(), Status> {
        let node_ctx = test_node_ctx(1);
        let channel_amount = 3_000_000;
        let chan_ctx = fund_test_channel(&node_ctx, channel_amount);
        let hash = PaymentHash([1; 32]);
        add_routed_incoming(&node_ctx.node, hash);

        // our outgoing HTLC is offered by us, the broadcaster
        let offered_htlcs = outgoing_htlc(hash, outgoing_cltv);
        let commit_num = 1;
        let feerate_per_kw = 1100;
        let fees = 20_000;
        let to_broadcaster = 1_000_000;
        let to_countersignatory = channel_amount - to_broadcaster - OUTGOING_SAT - fees;

        let mut commit_tx_ctx = channel_commitment(
            &node_ctx,
            &chan_ctx,
            commit_num,
            feerate_per_kw,
            to_broadcaster,
            to_countersignatory,
            offered_htlcs.clone(),
            vec![],
        );
        let (csig, hsigs) =
            counterparty_sign_holder_commitment(&node_ctx, &chan_ctx, &mut commit_tx_ctx);

        if phase2 {
            node_ctx.node.with_channel(&chan_ctx.channel_id, |chan| {
                chan.validate_holder_commitment_tx_phase2(
                    chan.setup.funding_outpoint,
                    commit_num,
                    feerate_per_kw,
                    to_broadcaster,
                    to_countersignatory,
                    offered_htlcs.clone(),
                    vec![],
                    &csig,
                    &hsigs,
                )
            })
        } else {
            validate_holder_commitment(&node_ctx, &chan_ctx, &commit_tx_ctx, &csig, &hsigs)
                .map(|_| ())
        }
    }

    #[test]
    fn cltv_delta_rejected_sign_counterparty_commitment_tx() {
        assert_cltv_delta_rejected(sign_counterparty_commitment(BAD_OUTGOING_CLTV, false));
    }

    #[test]
    fn cltv_delta_rejected_sign_counterparty_commitment_tx_phase2() {
        assert_cltv_delta_rejected(sign_counterparty_commitment(BAD_OUTGOING_CLTV, true));
    }

    #[test]
    fn cltv_delta_rejected_validate_holder_commitment_tx() {
        assert_cltv_delta_rejected(validate_holder_commitment_with_outgoing(
            BAD_OUTGOING_CLTV,
            false,
        ));
    }

    #[test]
    fn cltv_delta_rejected_validate_holder_commitment_tx_phase2() {
        assert_cltv_delta_rejected(validate_holder_commitment_with_outgoing(
            BAD_OUTGOING_CLTV,
            true,
        ));
    }

    #[test]
    fn cltv_good_delta_forward_accepted_phase2() {
        sign_counterparty_commitment(GOOD_OUTGOING_CLTV, true).expect("sign phase 2");
        validate_holder_commitment_with_outgoing(GOOD_OUTGOING_CLTV, true)
            .expect("validate phase 2");
    }

    #[test]
    fn cltv_good_delta_forward_accepted_tx_apis() {
        sign_counterparty_commitment(GOOD_OUTGOING_CLTV, false).expect("sign tx");
        validate_holder_commitment_with_outgoing(GOOD_OUTGOING_CLTV, false).expect("validate tx");
    }
}
