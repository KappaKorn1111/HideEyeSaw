//! The published schema fixtures are records as the engine writes them, so a
//! field added to one side only fails here or in the schema tests.

use hideeyesaw_policy::{
    ApprovalRecord, AuthorizationDecision, AuthorizationRequest, DecisionLogRecord,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

fn assert_round_trip<T: Serialize + DeserializeOwned>(schema: &str) {
    let path = format!(
        "{}/../../schemas/{schema}/v1/fixtures/valid-minimum.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let record: T = serde_json::from_value(fixture.clone()).unwrap();
    assert_eq!(serde_json::to_value(record).unwrap(), fixture, "{schema}");
}

#[test]
fn schema_fixtures_match_the_records_the_engine_writes() {
    assert_round_trip::<AuthorizationRequest>("authorization-request");
    assert_round_trip::<AuthorizationDecision>("authorization-decision");
    assert_round_trip::<ApprovalRecord>("approval");
    assert_round_trip::<DecisionLogRecord>("policy-decision-log");
}
