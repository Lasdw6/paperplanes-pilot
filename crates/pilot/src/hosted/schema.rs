use jsonschema::{Registry, Validator};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::LazyLock};

const PILOT: &str = "https://schemas.paperplanes.sh/pilot/v1.json";
const TYPES: &str = "https://schemas.paperplanes.sh/pilot/v1/hosted-types.schema.json";
const EXTENSIONS: &str =
    "https://schemas.paperplanes.sh/pilot/v1/hosted-placement-power.schema.json";
const PLACEMENT: &str = "https://schemas.paperplanes.sh/runtime/hosted-placement-v1.json";
const ELASTIC_DEFS: [&str; 5] = [
    "Status",
    "Request",
    "Outcome",
    "InventoryRequest",
    "Inventory",
];
const RUNTIME: &str = "https://schemas.paperplanes.sh/runtime/hosted-v1.json";

const ELASTIC: &str = "https://schemas.paperplanes.sh/runtime/hosted-elastic-v1.json";

static VALIDATORS: LazyLock<HashMap<String, Validator>> = LazyLock::new(|| {
    let mut pilot: Value = serde_json::from_str(include_str!(
        "../../../../contracts/pilot-protocol/v1/schema.json"
    ))
    .expect("vendored Pilot schema");
    pilot.as_object_mut().unwrap().remove("oneOf");
    let defs = pilot["$defs"].as_object_mut().unwrap();
    defs.remove("LegacyRequest");
    let pilot_defs: Vec<_> = defs.keys().cloned().collect();
    let runtime: Value = serde_json::from_str(include_str!(
        "../../../../contracts/vendor/runtime-hosted-v1.schema.json"
    ))
    .expect("vendored runtime schema");
    let types: Value = serde_json::from_str(include_str!(
        "../../../../contracts/pilot-protocol/v1/hosted-types.schema.json"
    ))
    .expect("vendored hosted types schema");
    let type_defs: Vec<_> = types["$defs"]
        .as_object()
        .expect("type definitions")
        .keys()
        .cloned()
        .collect();
    let extensions: Value = serde_json::from_str(include_str!(
        "../../../../contracts/pilot-protocol/v1/placement-power/schema.json"
    ))
    .expect("hosted placement and power schema");
    let placement: Value = serde_json::from_str(include_str!(
        "../../../../contracts/pilot-protocol/v1/placement-power/runtime-placement.schema.json"
    ))
    .expect("vendored runtime placement schema");
    let extension_defs: Vec<_> = extensions["$defs"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let placement_defs: Vec<_> = placement["$defs"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let elastic: Value = serde_json::from_str(include_str!(
        "../../../../contracts/vendor/runtime-elastic-v1.schema.json"
    ))
    .expect("vendored runtime elastic schema");
    let registry = Registry::new()
        .draft(jsonschema::Draft::Draft202012)
        .add(PILOT, pilot)
        .expect("Pilot schema URI")
        .add(TYPES, types)
        .expect("Hosted types schema URI")
        .add(RUNTIME, runtime)
        .expect("runtime schema URI")
        .add(EXTENSIONS, extensions)
        .expect("Pilot placement and power schema URI")
        .add(PLACEMENT, placement)
        .expect("runtime placement schema URI")
        .add(ELASTIC, elastic)
        .expect("runtime elastic schema URI")
        .prepare()
        .expect("local hosted schema registry");
    pilot_defs
        .into_iter()
        .map(|name| (PILOT, name))
        .chain(
            [
                "CreateOutcome",
                "PublicJwk",
                "SignerSetClaims",
                "DeleteAuthorizationClaims",
                "RevokeAccess",
            ]
            .map(|name| (RUNTIME, name.to_owned())),
        )
        .chain(extension_defs.into_iter().map(|name| (EXTENSIONS, name)))
        .chain(
            placement_defs
                .into_iter()
                .filter(|name| {
                    matches!(
                        name.as_str(),
                        "PlaceClaims" | "ConfirmClaims" | "SupersedeClaims"
                    )
                })
                .map(|name| (PLACEMENT, name)),
        )
        .chain(type_defs.into_iter().map(|name| (TYPES, name)))
        .chain(ELASTIC_DEFS.map(|name| (ELASTIC, name.to_owned())))
        .map(|(base, name)| {
            let validator = jsonschema::draft202012::options()
                .offline()
                .with_registry(&registry)
                .should_validate_formats(true)
                .build(&json!({"$ref": format!("{base}#/$defs/{name}")}))
                .expect("valid vendored hosted schema");
            // The elastic contract has short names that other contracts may use too.
            let prefix = if base == ELASTIC { "Elastic" } else { "" };
            (format!("{prefix}{name}"), validator)
        })
        .collect()
});

pub(super) fn valid(name: &str, value: &Value) -> bool {
    VALIDATORS[name].is_valid(value)
}

// serde_json's Value decoder normally treats repeated names as last-wins.
// Keep signed claims and forwarded payloads unambiguous at the trust boundary.
pub fn strict_json(bytes: &[u8]) -> Option<Value> {
    use serde::{
        Deserialize, Deserializer,
        de::{Error, MapAccess, SeqAccess, Visitor},
    };
    use std::fmt;

    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
            struct Json;
            impl<'de> Visitor<'de> for Json {
                type Value = Unique;
                fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str("JSON without duplicate keys")
                }
                fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Unique, M::Error> {
                    let mut result = serde_json::Map::new();
                    while let Some((key, Unique(value))) = map.next_entry()? {
                        if result.insert(key, value).is_some() {
                            return Err(M::Error::custom("duplicate key"));
                        }
                    }
                    Ok(Unique(Value::Object(result)))
                }
                fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Unique, S::Error> {
                    let mut result = Vec::new();
                    while let Some(Unique(value)) = seq.next_element()? {
                        result.push(value);
                    }
                    Ok(Unique(Value::Array(result)))
                }
                fn visit_unit<E: Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_str<E: Error>(self, value: &str) -> Result<Unique, E> {
                    Ok(Unique(json!(value)))
                }
                fn visit_bool<E: Error>(self, value: bool) -> Result<Unique, E> {
                    Ok(Unique(json!(value)))
                }
                fn visit_u64<E: Error>(self, value: u64) -> Result<Unique, E> {
                    Ok(Unique(json!(value)))
                }
                fn visit_i64<E: Error>(self, value: i64) -> Result<Unique, E> {
                    Ok(Unique(json!(value)))
                }
                // Hosted contracts use integer numbers only. Reject floating-point
                // spellings instead of having to normalize them for the runtime.
            }
            decoder.deserialize_any(Json)
        }
    }
    serde_json::from_slice::<Unique>(bytes)
        .ok()
        .map(|value| value.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_forwarding_against_the_vendored_contract() {
        let mut request = json!({
            "type": "hosted.request", "session_epoch": 1, "id": "req-1",
            "op": "runtime.hosted.get",
            "params": {"target": {
                "account_id": "account-1", "host_id": "host-1", "generation": 1,
                "sandbox_id": "00000000-0000-0000-0000-000000000001"
            }}
        });
        assert!(valid("runtime.hosted.get.request", &request));
        request["params"]["target"]["data_origin"] = json!("https://different.example");
        assert!(!valid("runtime.hosted.get.request", &request));
        assert!(strict_json(br#"{"target":{"host_id":"one","host_id":"two"}}"#).is_none());
        assert!(strict_json(br#"{"iat":123,"generation":1}"#).is_some());
    }
}
