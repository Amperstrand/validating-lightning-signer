#![no_main]

use libfuzzer_sys::fuzz_target;
use vls_fuzz::channel::RunOutcome;
use vls_fuzz::node_channel::{LifecycleAction, NodeChannelFuzz};

fuzz_target!(|data: Vec<LifecycleAction>| {
    let mut fuzz = NodeChannelFuzz::new();
    match fuzz.run_enforcing(data) {
        RunOutcome::Completed | RunOutcome::ExpectedPolicyError => {}
        RunOutcome::Unexpected(status) => panic!("unexpected error: {status:?}"),
    }
});
