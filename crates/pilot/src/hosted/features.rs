use super::*;

pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Features {
    pub placement_boot: Option<uuid::Uuid>,
    pub power: bool,
    pub type_sleep: bool,
    pub probe_failed: bool,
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
            type_sleep: supports("sandbox_type_sleep"),
            probe_failed: false,
        }
    }
}

pub(super) async fn probe(runtime: &HostedHttp, timeout: Duration) -> Option<Value> {
    match runtime
        .send(
            Method::GET,
            "/hosted/v1/features",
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
            "capabilities": ["sandbox_sleep_wake", "sandbox_type_sleep", "hosted.placement.v1", "another_feature"],
            "boot_id": boot,
        }));
        assert_eq!(
            discovered,
            Features {
                placement_boot: Some(boot),
                power: true,
                type_sleep: true,
                probe_failed: false,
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
}
