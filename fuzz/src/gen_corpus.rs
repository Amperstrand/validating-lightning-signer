//! Generate checked-in libFuzzer seed corpus files.
//!
//! Run from the `fuzz/` directory:
//!   cargo run --bin gen_corpus
//!
//! Channel seeds are written to `seeds/channel_enforcing/` and copied into
//! `corpus/channel_enforcing/`. Node-channel seeds use `seeds/node_channel_enforcing/`
//! and `corpus/node_channel_enforcing/`. Payment seeds use `seeds/node_payments_enforcing/`
//! and `corpus/node_payments_enforcing/`.

use std::fs;
use std::path::Path;
use vls_fuzz::channel::{decode_fuzz_actions, encode_fuzz_actions, Action};
use vls_fuzz::node_channel::{
    decode_lifecycle_actions, encode_lifecycle_actions, enforcing_node_channel_seeds,
    LifecycleAction,
};
use vls_fuzz::node_payments::{
    decode_payment_actions, encode_payment_actions, enforcing_node_payment_seeds, PaymentAction,
};
use vls_fuzz::seeds::enforcing_channel_seeds;

fn write_channel_seed(corpus_dir: &Path, name: &str, actions: &[Action]) {
    let bytes = encode_fuzz_actions(actions);
    let path = corpus_dir.join(name);
    fs::write(&path, &bytes).expect("write seed");
    let roundtrip = decode_fuzz_actions(&bytes).expect("roundtrip decode");
    assert_eq!(roundtrip, actions, "roundtrip mismatch for seed {name}");
    println!("wrote {} ({} bytes) -> {:?}", path.display(), bytes.len(), actions);
}

fn write_lifecycle_seed(corpus_dir: &Path, name: &str, actions: &[LifecycleAction]) {
    let bytes = encode_lifecycle_actions(actions);
    let path = corpus_dir.join(name);
    fs::write(&path, &bytes).expect("write seed");
    let roundtrip = decode_lifecycle_actions(&bytes).expect("roundtrip decode");
    assert_eq!(roundtrip, actions, "roundtrip mismatch for seed {name}");
    println!("wrote {} ({} bytes) -> {:?}", path.display(), bytes.len(), actions);
}

fn write_payment_seed(corpus_dir: &Path, name: &str, actions: &[PaymentAction]) {
    let bytes = encode_payment_actions(actions);
    let path = corpus_dir.join(name);
    fs::write(&path, &bytes).expect("write payment seed");
    let roundtrip = decode_payment_actions(&bytes).expect("roundtrip decode");
    assert_eq!(roundtrip, actions, "roundtrip mismatch for seed {name}");
    println!("wrote {} ({} bytes) -> {:?}", path.display(), bytes.len(), actions);
}

fn write_pair(fuzz_dir: &Path, relative: &str, write: impl Fn(&Path)) {
    let seeds_dir = fuzz_dir.join("seeds").join(relative);
    let corpus_dir = fuzz_dir.join("corpus").join(relative);
    fs::create_dir_all(&seeds_dir).expect("create seeds dir");
    fs::create_dir_all(&corpus_dir).expect("create corpus dir");
    write(&seeds_dir);
    for entry in fs::read_dir(&seeds_dir).expect("read seeds") {
        let entry = entry.expect("seed entry");
        fs::copy(entry.path(), corpus_dir.join(entry.file_name())).expect("copy seed to corpus");
    }
}

fn main() {
    let fuzz_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    write_pair(fuzz_dir, "channel_enforcing", |seeds_dir| {
        for (name, actions) in enforcing_channel_seeds() {
            write_channel_seed(seeds_dir, name, &actions);
        }
    });
    write_pair(fuzz_dir, "node_payments_enforcing", |seeds_dir| {
        for (name, actions) in enforcing_node_payment_seeds() {
            write_payment_seed(seeds_dir, name, &actions);
        }
    });
    write_pair(fuzz_dir, "node_channel_enforcing", |seeds_dir| {
        for (name, actions) in enforcing_node_channel_seeds() {
            write_lifecycle_seed(seeds_dir, name, &actions);
        }
    });
}
