use pilot_proto::{FromConsole, FromPilot};
use serde_json::Value;

#[test]
fn v0_wire_fixtures_roundtrip() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../contracts/pilot-protocol/v0/conformance.json"
    ))
    .unwrap();
    for example in fixture["pilot"].as_array().unwrap() {
        let decoded: FromPilot = serde_json::from_value(example.clone()).unwrap();
        assert_eq!(&serde_json::to_value(decoded).unwrap(), example);
    }
    for example in fixture["console"].as_array().unwrap() {
        let decoded: FromConsole = serde_json::from_value(example.clone()).unwrap();
        assert_eq!(&serde_json::to_value(decoded).unwrap(), example);
    }
}
