//! Deterministic, valid invoice fixtures. Parsing arbitrary wire data belongs to other targets.
use lightning_signer::bitcoin::hashes::{sha256, Hash};
use lightning_signer::bitcoin::secp256k1::{All, Keypair, PublicKey, Secp256k1, SecretKey};
use lightning_signer::invoice::{bolt11, Invoice};
use lightning_signer::lightning::blinded_path::payment::{
    BlindedPaymentPath, Bolt12OfferContext, PaymentConstraints, PaymentContext,
    UnauthenticatedReceiveTlvs,
};
use lightning_signer::lightning::ln::channelmanager::PaymentId;
use lightning_signer::lightning::ln::inbound_payment::ExpandedKey;
use lightning_signer::lightning::offers::invoice::UnsignedBolt12Invoice;
use lightning_signer::lightning::offers::invoice_request::InvoiceRequestFields;
use lightning_signer::lightning::offers::nonce::Nonce;
use lightning_signer::lightning::offers::offer::{OfferBuilder, OfferId};
use lightning_signer::lightning::sign::EntropySource;
use lightning_signer::lightning::types::payment::{PaymentHash, PaymentSecret};
use std::sync::OnceLock;
use std::time::Duration;

pub(crate) fn secp() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

pub(crate) fn payee_key() -> SecretKey {
    SecretKey::from_slice(&[43; 32]).unwrap()
}

pub(crate) fn payee() -> PublicKey {
    static PAYEE: OnceLock<PublicKey> = OnceLock::new();
    *PAYEE.get_or_init(|| PublicKey::from_secret_key(secp(), &payee_key()))
}

pub(crate) fn raw_bolt11(
    hash: PaymentHash,
    amount_msat: u64,
    created: u64,
    expiry: u32,
    variant: u8,
) -> bolt11::RawBolt11Invoice {
    bolt11::InvoiceBuilder::new(bolt11::Currency::BitcoinTestnet)
        .description(format!("payment fuzz {variant}"))
        .payment_hash(sha256::Hash::from_byte_array(hash.0))
        .payment_secret(bolt11::PaymentSecret([7; 32]))
        .duration_since_epoch(Duration::from_secs(created))
        .expiry_time(Duration::from_secs(expiry as u64))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(amount_msat)
        .build_raw()
        .expect("valid BOLT11 fixture")
}

struct FixedEntropy;
impl EntropySource for FixedEntropy {
    fn get_secure_random_bytes(&self) -> [u8; 32] {
        [42; 32]
    }
}

/// The high bit of the fixture variant selects an offer with no advertised amount.
/// The remaining invoice fields, including the payer-selected amount, stay explicit.
pub(crate) const AMOUNTLESS_OFFER: u8 = 0x80;

pub(crate) fn offer_amount_msat(amount_msat: u64, variant: u8) -> Option<u64> {
    (variant & AMOUNTLESS_OFFER == 0).then_some(amount_msat)
}

pub(crate) fn unsigned_bolt12(
    signing_pubkey: PublicKey,
    hash: PaymentHash,
    offer_amount_msat: Option<u64>,
    payer_amount_msat: u64,
    created: u64,
    expiry: u32,
    variant: u8,
) -> UnsignedBolt12Invoice {
    let secp = secp();
    let entropy = FixedEntropy;
    let nonce = Nonce::from_entropy_source(&entropy);
    let expanded_key = ExpandedKey::new([42; 32]);
    let payer = Keypair::from_secret_key(secp, &SecretKey::from_slice(&[42; 32]).unwrap());
    let context = PaymentContext::Bolt12Offer(Bolt12OfferContext {
        offer_id: OfferId([22; 32]),
        invoice_request: InvoiceRequestFields {
            payer_signing_pubkey: payer.public_key(),
            quantity: None,
            payer_note_truncated: None,
            human_readable_name: None,
        },
    });
    let tlvs = UnauthenticatedReceiveTlvs {
        payment_secret: PaymentSecret([33; 32]),
        payment_constraints: PaymentConstraints { max_cltv_expiry: 0, htlc_minimum_msat: 0 },
        payment_context: context,
    }
    .authenticate(nonce, &expanded_key);
    let path = BlindedPaymentPath::new(&[], signing_pubkey, tlvs, u64::MAX, 18, &entropy, secp)
        .expect("blinded payment path");
    let mut offer =
        OfferBuilder::new(signing_pubkey).description(format!("payment fuzz {variant}"));
    if let Some(amount_msat) = offer_amount_msat {
        offer = offer.amount_msats(amount_msat);
    }
    offer
        .build()
        .unwrap()
        .request_invoice(&expanded_key, nonce, secp, PaymentId([1; 32]))
        .unwrap()
        // An amountless offer needs the payer's amount in the request. Supplying it also
        // permits zero-valued fixtures, since LDK omits a zero amount from an offer.
        .amount_msats(payer_amount_msat)
        .unwrap()
        .build_and_sign()
        .unwrap()
        .respond_with_no_std(vec![path], hash, Duration::from_secs(created))
        .unwrap()
        .relative_expiry(expiry)
        .build()
        .expect("valid BOLT12 fixture")
}

pub(crate) fn outgoing(
    bolt12: bool,
    hash: PaymentHash,
    amount_msat: u64,
    created: u64,
    expiry: u32,
    variant: u8,
) -> Invoice {
    let secp = secp();
    if bolt12 {
        let invoice = unsigned_bolt12(
            payee(),
            hash,
            offer_amount_msat(amount_msat, variant),
            amount_msat,
            created,
            expiry,
            variant,
        );
        let keys = Keypair::from_secret_key(secp, &payee_key());
        Invoice::Bolt12(
            invoice
                .sign(|message: &UnsignedBolt12Invoice| {
                    Ok(secp.sign_schnorr_no_aux_rand(message.as_ref().as_digest(), &keys))
                })
                .expect("sign BOLT12 fixture"),
        )
    } else {
        let raw = raw_bolt11(hash, amount_msat, created, expiry, variant);
        let signed = raw
            .sign::<_, ()>(|message| Ok(secp.sign_ecdsa_recoverable(message, &payee_key())))
            .unwrap();
        Invoice::Bolt11(bolt11::Bolt11Invoice::from_signed(signed).expect("signed BOLT11 fixture"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightning_signer::invoice::InvoiceAttributes;
    use lightning_signer::lightning::offers::offer::Amount;

    #[test]
    fn amountless_offer_keeps_payer_selected_invoice_amount() {
        for payer_amount_msat in [0, 1, 20_000_000, 20_000_999] {
            let invoice = unsigned_bolt12(
                payee(),
                PaymentHash([3; 32]),
                None,
                payer_amount_msat,
                1_700_000_000,
                3600,
                0,
            );
            assert_eq!(invoice.amount(), None, "offer must omit its amount");
            assert_eq!(invoice.amount_msats(), payer_amount_msat);
        }
    }

    #[test]
    fn advertised_offer_amount_and_payer_amount_are_independent() {
        let invoice = unsigned_bolt12(
            payee(),
            PaymentHash([3; 32]),
            Some(20_000_000),
            21_000_000,
            1_700_000_000,
            3600,
            0,
        );
        assert_eq!(invoice.amount(), Some(Amount::Bitcoin { amount_msats: 20_000_000 }));
        assert_eq!(invoice.amount_msats(), 21_000_000);
    }

    #[test]
    fn fuzz_variant_selects_amountless_offer_and_preserves_determinism() {
        let create = |variant| {
            outgoing(true, PaymentHash([3; 32]), 20_000_000, 1_700_000_000, 3600, variant)
        };
        let advertised = create(0);
        let selected = create(AMOUNTLESS_OFFER);
        let replay = create(AMOUNTLESS_OFFER);
        assert_eq!(selected.invoice_hash(), replay.invoice_hash());
        assert_eq!(selected.amount_milli_satoshis(), 20_000_000);
        if let Invoice::Bolt12(invoice) = selected {
            assert_eq!(invoice.amount(), None);
        } else {
            panic!("BOLT12 fixture expected");
        }
        if let Invoice::Bolt12(invoice) = advertised {
            assert_eq!(invoice.amount(), Some(Amount::Bitcoin { amount_msats: 20_000_000 }));
        } else {
            panic!("BOLT12 fixture expected");
        }
    }
}
