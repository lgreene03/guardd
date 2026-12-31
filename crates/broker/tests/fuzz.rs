//! `guard-broker`'s configuration, root's own, fed mutated input: the
//! helper's code directory hash is taken only as the file's one form gives
//! it.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use fuzz::Target;

/// This test's own reading of the file: version 1 and a hash of 40 hex
/// digits, not all zero, and nothing else.
fn read_plainly(text: &str) -> Option<[u8; 20]> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let o = v.as_object()?;
    if o.len() != 2 || o.get("version")?.as_u64()? != 1 {
        return None;
    }
    let hex = o.get("helper_cdhash")?.as_str()?;
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    (out != [0; 20]).then_some(out)
}

#[test]
fn the_helpers_hash_is_taken_only_in_its_form() {
    let corpus = vec![br#"{"version":1,"helper_cdhash":"0123456789abcdef0123456789ABCDEF01234567"}"#.to_vec(), br#"{"version": 1, "helper_cdhash": "2e3eb377881dca0f24c407abcc4b933ec3d66ecf"}"#.to_vec()];
    fuzz::run(Target::new("broker-config", corpus), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        // The reader refuses a field named twice too, which a JSON value
        // cannot show, so only what it takes is held to the plain reading.
        if let Some(h) = broker::config::parse(&text) {
            assert_eq!(Some(h), read_plainly(&text), "{text:?}");
        }
    });
}
