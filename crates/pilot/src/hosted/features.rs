use super::*;

/// Runtimes before 0.1.0-alpha.28 ignore the query and send no `placement` object.
/// Newer ones send it only when asked.
pub(super) const PATH: &str = "/hosted/v1/features?placement=1";
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Features {
    pub placement_boot: Option<uuid::Uuid>,
    pub power: bool,
    pub elastic: bool,
    pub type_sleep: bool,
    /// The server may put sandboxes to sleep. Without it, one that is asleep can still wake.
    pub sleep_enabled: bool,
    /// The runtime says why a sandbox cannot sleep.
    pub cannot_sleep: bool,
    /// The server can keep sleeping sandboxes in S3 and says how many are there.
    pub sleep_storage: bool,
    pub probe_failed: bool,
    pub confirmation: Option<Confirmation>,
}

/// Whether the runtime waits for a signed confirmation after a reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Confirmation {
    pub waits: bool,
    pub database: Option<uuid::Uuid>,
}

impl Confirmation {
    /// `None` for an answer that contradicts itself or cannot be read.
    fn from_runtime(reply: &Value, boot: uuid::Uuid) -> Option<Self> {
        let id = |value: &Value| {
            uuid::Uuid::parse_str(value.as_str()?)
                .ok()
                .filter(|id| !id.is_nil())
        };
        let Some(placement) = reply.get("placement") else {
            return Some(Self {
                waits: false,
                database: None,
            });
        };
        if id(&placement["boot_id"]) != Some(boot) {
            return None;
        }
        Some(Self {
            waits: match placement.get("waits_for_confirmation") {
                None => false,
                Some(waits) => waits.as_bool()?,
            },
            database: match placement.get("database_id") {
                None => None,
                Some(database) => Some(id(database)?),
            },
        })
    }
}

impl Features {
    pub(super) fn from_runtime(reply: &Value) -> Self {
        let Some(capabilities) = reply["capabilities"].as_array() else {
            return Self::default();
        };
        if !capabilities.iter().all(Value::is_string) {
            return Self::default();
        }
        let supports = |name: &str| {
            capabilities
                .iter()
                .any(|value| value.as_str() == Some(name))
        };
        let placement_boot = supports(pilot_link::PLACEMENT_CAPABILITY)
            .then(|| uuid::Uuid::parse_str(reply["boot_id"].as_str()?).ok())
            .flatten()
            .filter(|boot| !boot.is_nil());
        Self {
            placement_boot,
            power: supports("sandbox_sleep_wake"),
            elastic: supports(pilot_link::ELASTIC_CAPABILITY),
            type_sleep: supports("sandbox_type_sleep"),
            sleep_enabled: supports("sandbox_sleep_enabled"),
            cannot_sleep: supports("sandbox_cannot_sleep"),
            sleep_storage: supports("sandbox_sleep_storage"),
            probe_failed: false,
            confirmation: placement_boot.and_then(|boot| Confirmation::from_runtime(reply, boot)),
        }
    }
}

pub(super) async fn probe(runtime: &HostedHttp, timeout: Duration) -> Option<Value> {
    match runtime
        .send(
            Method::GET,
            PATH,
            HostedCredential::Lifecycle,
            &Value::Null,
            timeout,
        )
        .await
    {
        Ok(features)
            if features["capabilities"]
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)) =>
        {
            Some(features)
        }
        Err(HostedHttpError::Status(StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED)) => {
            Some(Value::Null)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_supported_runtime_features() {
        let boot = uuid::Uuid::from_u128(1);
        let discovered = Features::from_runtime(&json!({
            "capabilities": ["sandbox_sleep_wake", "sandbox_type_sleep", "hosted.placement.v1", "hosted.elastic.v1", "another_feature"],
            "boot_id": boot,
        }));
        assert_eq!(
            discovered,
            Features {
                placement_boot: Some(boot),
                power: true,
                elastic: true,
                type_sleep: true,
                sleep_enabled: false,
                cannot_sleep: false,
                sleep_storage: false,
                probe_failed: false,
                confirmation: Some(Confirmation {
                    waits: false,
                    database: None,
                }),
            }
        );
        for reply in [
            Value::Null,
            json!({"capabilities": ["hosted.placement.v1", "hosted.power.v1"], "boot_id": "invalid"}),
            json!({"capabilities": ["sandbox_types"], "boot_id": boot}),
        ] {
            assert_eq!(Features::from_runtime(&reply), Features::default());
        }
    }
    #[test]
    fn only_a_clear_answer_for_this_boot_counts_as_waiting() {
        let boot = uuid::Uuid::from_u128(1);
        let database = uuid::Uuid::from_u128(2);
        let read = |placement: Option<Value>| {
            let mut reply = json!({"capabilities": ["hosted.placement.v1"], "boot_id": boot});
            if let Some(placement) = placement {
                reply["placement"] = placement;
            }
            let features = Features::from_runtime(&reply);
            assert_eq!(features.placement_boot, Some(boot));
            features.confirmation
        };
        let answer = |waits, database| Some(Confirmation { waits, database });
        for (placement, expected) in [
            // Runtimes before 0.1.0-alpha.28.
            (None, answer(false, None)),
            (Some(json!({"boot_id": boot})), answer(false, None)),
            (
                Some(json!({"boot_id": boot, "waits_for_confirmation": false})),
                answer(false, None),
            ),
            (
                Some(json!({"boot_id": boot, "waits_for_confirmation": true, "new": 1})),
                answer(true, None),
            ),
            (
                Some(
                    json!({"boot_id": boot, "database_id": database, "waits_for_confirmation": true}),
                ),
                answer(true, Some(database)),
            ),
            // Another boot, or not readable.
            (
                Some(json!({"boot_id": database, "waits_for_confirmation": true})),
                None,
            ),
            (Some(json!({"waits_for_confirmation": true})), None),
            (
                Some(json!({"boot_id": boot, "waits_for_confirmation": "true"})),
                None,
            ),
            (
                Some(json!({"boot_id": boot, "database_id": "x", "waits_for_confirmation": true})),
                None,
            ),
            (Some(Value::Null), None),
        ] {
            assert_eq!(read(placement.clone()), expected, "{placement:?}");
        }
    }
}
