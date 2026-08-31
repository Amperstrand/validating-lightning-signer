//! Generate checked-in libFuzzer seed corpus files for channel targets.
//!
//! Run from the `fuzz/` directory:
//!   cargo run --bin gen_corpus
//!
//! Seeds are written to `seeds/channel_enforcing/` and copied into
//! `corpus/channel_enforcing/` for local `cargo fuzz` runs.

use std::fs;
use std::path::Path;
use vls_fuzz::channel::{decode_fuzz_actions, encode_fuzz_actions, Action};
use vls_fuzz::seeds::enforcing_channel_seeds;

fn write_seed(corpus_dir: &Path, name: &str, actions: &[Action]) {
    let bytes = encode_fuzz_actions(actions);
    let path = corpus_dir.join(name);
    fs::write(&path, &bytes).expect("write seed");
    let roundtrip = decode_fuzz_actions(&bytes).expect("roundtrip decode");
    assert_eq!(roundtrip, actions, "roundtrip mismatch for seed {name}");
    println!("wrote {} ({} bytes) -> {:?}", path.display(), bytes.len(), actions);
}

fn main() {
    let fuzz_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let seeds_dir = fuzz_dir.join("seeds/channel_enforcing");
    let corpus_dir = fuzz_dir.join("corpus/channel_enforcing");
    fs::create_dir_all(&seeds_dir).expect("create seeds dir");
    fs::create_dir_all(&corpus_dir).expect("create corpus dir");

    for (name, actions) in enforcing_channel_seeds() {
        write_seed(&seeds_dir, name, &actions);
        fs::copy(seeds_dir.join(name), corpus_dir.join(name)).expect("copy seed to corpus");
    }
}
