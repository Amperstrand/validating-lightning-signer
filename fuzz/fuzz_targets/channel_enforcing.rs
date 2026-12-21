#![no_main]

use libfuzzer_sys::fuzz_target;
use vls_fuzz::channel::{Action, ChannelFuzz, PolicyMode, RunOutcome};

fuzz_target!(|data: Vec<Action>| {
    let mut fuzz = ChannelFuzz::with_policy(PolicyMode::Enforcing);
    match fuzz.run_enforcing(data) {
        RunOutcome::Completed | RunOutcome::ExpectedPolicyError => {}
        RunOutcome::Unexpected(status) => panic!("unexpected error: {status:?}"),
    }
});
