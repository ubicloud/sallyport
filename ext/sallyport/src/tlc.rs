//! What the tests read of the files that TLC writes for them.

use std::collections::HashMap;

/// Reads a record as TLC prints it. Returns each field's value under
/// its path, as "from.pair.done". A string has lost its quotes.
pub fn fields(record: &str) -> HashMap<String, String> {
    let (mut fields, mut path) = (HashMap::new(), Vec::new());
    let mut rest = record.strip_prefix('[').expect("a record");
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        if let Some(after) = rest.strip_prefix(']') {
            rest = after;
            if path.pop().is_none() {
                break;
            }
            continue;
        }
        let (name, after) = rest.split_once(" |-> ").expect("a field");
        path.push(name);
        if let Some(inner) = after.strip_prefix('[') {
            rest = inner;
            continue;
        }
        let end = after.find([',', ']']).expect("the end of a value");
        fields.insert(path.join("."), after[..end].trim_matches('"').to_string());
        path.pop();
        rest = &after[end..];
    }
    assert!(rest.is_empty(), "a record ends with its bracket");
    fields
}
