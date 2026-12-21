#![no_main]

use libfuzzer_sys::fuzz_target;
use vls_fuzz::channel::RunOutcome;
use vls_fuzz::node_payments::{NodePaymentsFuzz, PaymentAction};

fuzz_target!(|actions: Vec<PaymentAction>| {
    if let RunOutcome::Unexpected(status) = NodePaymentsFuzz::new().run_enforcing(actions) {
        panic!("unexpected payment outcome: {status:?}");
    }
});
