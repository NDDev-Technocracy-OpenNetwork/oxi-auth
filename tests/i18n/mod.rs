//! Shared multilingual inputs for unit and integration tests.
//! Keep whitespace, control characters and Unicode normalization exactly as supplied.

use std::collections::BTreeMap;
use std::sync::OnceLock;

pub fn get(name: &str) -> &'static str {
    static SAMPLES: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    let samples = SAMPLES.get_or_init(|| {
        serde_json::from_str(include_str!("strings.json")).expect("valid language fixtures")
    });
    &samples[name]
}
