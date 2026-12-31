use meshkeep_handover::receipt::*;
use serde_json::{Value, from_value, json};

// Pinned CC BY 4.0 data. See README for attribution and source.
#[test]
fn decisions_match_the_independent_public_examples() {
    let vectors: Value = serde_json::from_str(include_str!("receipts.json")).unwrap();
    let request: Request = from_value(vectors["task"].clone()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 18);
    for case in cases {
        let mut fields = vectors["receipt"].clone();
        if let Some(changes) = case["receipt"].as_object() {
            fields.as_object_mut().unwrap().extend(changes.clone());
        }
        let receipt: Receipt = from_value(fields).unwrap();
        let seen = Observation {
            now: from_value(case["now"].clone()).unwrap(),
            verified: case["verified"].as_bool().unwrap_or(true),
            persisted: case["persisted"].as_bool().unwrap_or(true),
            cancelled: case["cancelled"].as_bool().unwrap_or(false),
        };
        assert_eq!(
            json!(request.assess(&receipt, seen)),
            case["expect"],
            "{}",
            case["name"]
        );
    }
}
