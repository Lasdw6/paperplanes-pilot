use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::{ErrorCode, MAX_SAFE_JSON_INTEGER};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

pub(crate) const SUBPROTOCOL: &str = "paperplanes.pilot.v1";
pub(crate) const AUTHORITY_CAPABILITY: &str = "hosted.authority_proof.v1";
pub const BACKUP_CAPABILITY: &str = "hosted.backup.v1";
pub const PLACEMENT_CAPABILITY: &str = "hosted.placement.v1";
pub const PLACEMENT_CONFIRMATION_CAPABILITY: &str = "hosted.placement.confirmation.v1";
pub const ELASTIC_CAPABILITY: &str = "hosted.elastic.v1";
pub const POWER_CAPABILITY: &str = "hosted.power.v1";
pub const POWER_ENABLED_CAPABILITY: &str = "hosted.power.enabled.v1";
pub const CANNOT_SLEEP_CAPABILITY: &str = "hosted.power.cannot_sleep.v1";
pub const SLEEP_STORAGE_CAPABILITY: &str = "hosted.power.storage.v1";
pub const TYPES_CAPABILITY: &str = "hosted.types.v1";
pub const TYPE_SLEEP_CAPABILITY: &str = "hosted.types.sleep.v1";
pub const CAPACITY_CAPABILITY: &str = "hosted.capacity.v1";
pub const HEALTH_CAPABILITY: &str = "hosted.health.v1";
/// Needs `CAPACITY_CAPABILITY` too, because the runtime answers both together.
pub const IMAGE_CHECK_CAPABILITY: &str = "hosted.image-check.v1";
pub const OPERATIONS_CAPABILITY: &str = "hosted.operations.v2";
pub const SIGNED_RELEASES_CAPABILITY: &str = "hosted.operations.signed-releases.v1";
pub const SIGNER_FENCE_CAPABILITY: &str = "hosted.signer-fence.v1";
pub const SIGNER_REPORT_CAPABILITY: &str = "hosted.signer-report.v1";

#[derive(Clone, Copy)]
pub struct HealthReport {
    pub certificate_expires_at_unix: Option<u64>,
    pub operations: bool,
    pub recovery: bool,
}
pub const CREATE_CREDIT: u32 = 1;
pub const USAGE_EVENT_CREDIT: u32 = 32;

#[derive(Default)]
pub struct HostedHello<'a> {
    pub host_id: &'a str,
    pub runtime_revision: &'a str,
    pub revocation_sequence: u64,
    pub placement_boot_id: Option<uuid::Uuid>,
    pub capabilities: Vec<&'static str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelloAck {
    #[serde(rename = "type")]
    kind: String,
    version: String,
    pub session_epoch: u64,
    pub capabilities: Vec<String>,
    create_credit: u32,
    usage_event_credit: u32,
    #[serde(default)]
    pub cert_renewal: bool,
}

impl HelloAck {
    pub fn valid(&self, hello: &HostedHello<'_>) -> bool {
        self.kind == "hello_ack"
            && self.version == "v1"
            && (1..=MAX_SAFE_JSON_INTEGER).contains(&self.session_epoch)
            && self.create_credit <= CREATE_CREDIT
            && self.create_credit > 0
            && (1..=USAGE_EVENT_CREDIT).contains(&self.usage_event_credit)
            && self.capabilities.len() <= hello.capabilities.len()
            && (!self
                .capabilities
                .iter()
                .any(|feature| feature == TYPE_SLEEP_CAPABILITY)
                || self
                    .capabilities
                    .iter()
                    .any(|feature| feature == TYPES_CAPABILITY))
            && (!self
                .capabilities
                .iter()
                .any(|feature| feature == PLACEMENT_CONFIRMATION_CAPABILITY)
                || self
                    .capabilities
                    .iter()
                    .any(|feature| feature == PLACEMENT_CAPABILITY))
            && self
                .capabilities
                .iter()
                .enumerate()
                .all(|(index, feature)| {
                    hello.capabilities.contains(&feature.as_str())
                        && !self.capabilities[..index].contains(feature)
                })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum HostedOp {
    #[serde(rename = "runtime.hosted.create")]
    Create,
    #[serde(rename = "runtime.hosted.snapshot_list")]
    SnapshotList,
    #[serde(rename = "runtime.hosted.snapshot_get")]
    SnapshotGet,
    #[serde(rename = "runtime.hosted.snapshot_restore")]
    SnapshotRestore,
    #[serde(rename = "runtime.hosted.create_status")]
    CreateStatus,
    #[serde(rename = "runtime.hosted.get")]
    Get,
    #[serde(rename = "runtime.hosted.list")]
    List,
    #[serde(rename = "runtime.hosted.patch")]
    Patch,
    #[serde(rename = "runtime.hosted.set_drain")]
    SetDrain,
    #[serde(rename = "runtime.hosted.revoke_access")]
    RevokeAccess,
    #[serde(rename = "runtime.hosted.delete")]
    Delete,
    #[serde(rename = "runtime.hosted.install_signers")]
    InstallSigners,
    #[serde(rename = "runtime.hosted.place")]
    Place,
    #[serde(rename = "runtime.hosted.confirm")]
    Confirm,
    #[serde(rename = "runtime.hosted.supersede")]
    Supersede,
    #[serde(rename = "runtime.hosted.sleep_policy")]
    SleepPolicy,
    #[serde(rename = "runtime.hosted.sleep")]
    Sleep,
    #[serde(rename = "runtime.hosted.wake")]
    Wake,
    #[serde(rename = "runtime.hosted.type_put")]
    TypePut,
    #[serde(rename = "runtime.hosted.type_list")]
    TypeList,
    #[serde(rename = "runtime.hosted.elastic")]
    Elastic,
}

/// Changes that need reconciliation wait while access to the server changes. A revocation
/// waits for no order. If it takes the key that signed a running one, the runtime stops it.
pub(crate) const ACCESS_LANE: usize = 1;
/// A release can take minutes. It holds up only its own sandbox: its order is in the journal
/// before it waits for anything, and the runtime does one thing at a time for a sandbox.
const PLACEMENT_LANE: usize = 8;
pub(crate) const LANES: usize = 9;

/// Whether a request can start although one of an earlier connection still runs in its
/// lane. Reads change nothing. Access changes wait for each other. Pilot itself keeps
/// releases and confirmations of one sandbox apart. Everything else waits, as on one
/// connection. A restore or a place waits only for itself.
pub(crate) fn runs_beside_earlier(lane: usize) -> bool {
    matches!(lane, 0 | ACCESS_LANE | 3 | 5 | PLACEMENT_LANE)
}

impl HostedOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "runtime.hosted.create",
            Self::CreateStatus => "runtime.hosted.create_status",
            Self::SnapshotList => "runtime.hosted.snapshot_list",
            Self::SnapshotGet => "runtime.hosted.snapshot_get",
            Self::SnapshotRestore => "runtime.hosted.snapshot_restore",
            Self::Get => "runtime.hosted.get",
            Self::List => "runtime.hosted.list",
            Self::Patch => "runtime.hosted.patch",
            Self::SetDrain => "runtime.hosted.set_drain",
            Self::RevokeAccess => "runtime.hosted.revoke_access",
            Self::Delete => "runtime.hosted.delete",
            Self::InstallSigners => "runtime.hosted.install_signers",
            Self::Place => "runtime.hosted.place",
            Self::Confirm => "runtime.hosted.confirm",
            Self::Supersede => "runtime.hosted.supersede",
            Self::SleepPolicy => "runtime.hosted.sleep_policy",
            Self::Sleep => "runtime.hosted.sleep",
            Self::Wake => "runtime.hosted.wake",
            Self::TypePut => "runtime.hosted.type_put",
            Self::TypeList => "runtime.hosted.type_list",
            Self::Elastic => "runtime.hosted.elastic",
        }
    }

    pub fn capability(self) -> &'static str {
        match self {
            Self::List => "hosted.inventory.v1",
            Self::SnapshotList | Self::SnapshotGet | Self::SnapshotRestore => BACKUP_CAPABILITY,
            Self::RevokeAccess => "hosted.revocation.v1",
            Self::Delete => "hosted.customer_delete.v1",
            Self::InstallSigners => "hosted.signers.v1",
            Self::Place | Self::Confirm | Self::Supersede => PLACEMENT_CAPABILITY,
            Self::SleepPolicy | Self::Sleep | Self::Wake => POWER_CAPABILITY,
            Self::TypePut | Self::TypeList => TYPES_CAPABILITY,
            Self::Elastic => ELASTIC_CAPABILITY,
            _ => "hosted.lifecycle.v1",
        }
    }

    pub(crate) fn only_reads(self) -> bool {
        matches!(self.lane(), 0 | 5)
    }

    pub(crate) fn requires_reconciliation(self) -> bool {
        matches!(self.lane(), 2..=4 | 6)
    }

    pub fn placement_reconciliation(self) -> bool {
        matches!(self, Self::Confirm | Self::Supersede)
    }

    pub(crate) fn lane(self) -> usize {
        match self {
            Self::Get
            | Self::List
            | Self::CreateStatus
            | Self::SnapshotList
            | Self::SnapshotGet => 0,
            Self::SnapshotRestore | Self::Place => 3,
            Self::RevokeAccess | Self::InstallSigners => ACCESS_LANE,
            Self::TypePut | Self::SleepPolicy => 4,
            Self::TypeList => 5,
            Self::Sleep | Self::Wake => 6,
            Self::Elastic => 7,
            Self::Confirm | Self::Supersede => PLACEMENT_LANE,
            _ => 2,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedRequest {
    #[serde(rename = "type")]
    pub kind: String,
    pub session_epoch: u64,
    pub id: String,
    pub op: HostedOp,
    pub params: Box<RawValue>,
    pub signer_set_version: Option<u64>,
    /// Whether this session's Console accepted `hosted.placement.v1`. Never on the wire.
    #[serde(skip)]
    pub placement: bool,
}

impl HostedRequest {
    pub(crate) fn requires_type_capability(&self) -> bool {
        self.op == HostedOp::SnapshotRestore
            && serde_json::from_str::<Value>(self.params.get())
                .is_ok_and(|params| params["source"].get("profile_revision").is_some())
    }

    /// What the order is called when it is sent again. `None` if that can't be said, so that it
    /// may have come before. It is not checked here whether the order is allowed.
    pub(crate) fn order_key(&self) -> Option<String> {
        let params: Value = serde_json::from_str(self.params.get()).ok()?;
        let target = |target: &Value| {
            let generation = target["generation"].as_u64()?;
            Some(format!("{}:{generation}", target["sandbox_id"].as_str()?))
        };
        let key = match self.op {
            HostedOp::Create => &params["attempt"]["attempt_key"],
            HostedOp::SnapshotRestore => &params["create"]["attempt"]["attempt_key"],
            HostedOp::Patch | HostedOp::SetDrain => &params["mutation_id"],
            HostedOp::Delete => &params["request"]["operation_id"],
            HostedOp::Sleep | HostedOp::Wake => return target(&params["target"]),
            HostedOp::Place => {
                let claims = params["signed_order"].as_str()?.split('.').nth(1)?;
                let claims = URL_SAFE_NO_PAD.decode(claims).ok()?;
                return target(&serde_json::from_slice::<Value>(&claims).ok()?["target"]);
            }
            _ => return None,
        };
        key.as_str().map(str::to_owned)
    }

    pub(crate) fn requires_power_capability(&self) -> bool {
        self.op == HostedOp::List
            && serde_json::from_str::<Value>(self.params.get())
                .is_ok_and(|params| params.get("include_power").is_some())
    }

    pub fn response(&self, outcome: HostedOutcome) -> Value {
        let mut response = json!({
            "type": "hosted.response",
            "session_epoch": self.session_epoch,
            "id": self.id,
            "op": self.op.as_str(),
        });
        match outcome {
            Ok(result) => {
                response["status"] = json!("ok");
                response["result"] = result;
            }
            Err((code, dispatched)) => {
                response["status"] = json!("error");
                if let Some(reason) = code.in_use_reason() {
                    response["code"] = json!("sandbox_in_use");
                    response["reason"] = json!(reason);
                } else if let ErrorCode::SandboxNotBackedUp(gap) = code {
                    response["code"] = json!("sandbox_not_backed_up");
                    response["reason"] = json!(gap.reason);
                    if let Some(at) = gap.captured_at_ms.and_then(utc) {
                        response["captured_at"] = json!(at);
                    }
                    if let Some(state) = gap.disk_state {
                        response["disk_state"] = json!(state);
                    }
                } else {
                    response["code"] = json!(code);
                }
                response["dispatch"] = json!(if dispatched {
                    "outcome_unknown"
                } else {
                    "not_dispatched"
                });
            }
        }
        response
    }
}

fn utc(unix_ms: u64) -> Option<String> {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(unix_ms) * 1_000_000)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

pub type HostedOutcome = Result<Value, (ErrorCode, bool)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAuthorityChallenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub request_id: String,
    pub path: String,
    pub body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReconcileAck {
    #[serde(rename = "type")]
    pub kind: String,
    pub host_id: String,
    pub session_epoch: u64,
    pub inventory_sequence: u64,
    pub revocation_sequence: u64,
    pub revocation_watermark: String,
    pub placement_boot_id: Option<uuid::Uuid>,
    pub placement_orders: Option<Vec<String>>,
}
