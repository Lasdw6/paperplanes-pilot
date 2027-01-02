use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION: &str = "v0";
pub const SUBPROTOCOL: &str = "paperplanes.pilot.v0";
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;
pub const MAX_FILE_BYTES: usize = 64 * 1024;
pub const MAX_EXEC_OUTPUT_BYTES: usize = 32 * 1024;
pub const MAX_EXEC_TIMEOUT_MS: u32 = 5_000;
pub const MAX_SAFE_JSON_INTEGER: u64 = (1 << 53) - 1;

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn valid_identifier(value: &str) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

pub fn valid_sandbox_id(value: &str) -> bool {
    uuid::Uuid::try_parse(value).is_ok_and(|id| id.hyphenated().to_string() == value)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Identity {
    pub account_id: String,
    pub pilot_id: String,
}

impl Identity {
    pub fn valid(&self) -> bool {
        valid_identifier(&self.account_id) && valid_identifier(&self.pilot_id)
    }

    pub fn san_uri(&self) -> String {
        format!(
            "spiffe://paperplanes/account/{}/pilot/{}",
            self.account_id, self.pilot_id
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Op {
    #[serde(rename = "runtime.health")]
    Health,
    #[serde(rename = "runtime.sandboxes.list")]
    SandboxesList,
    #[serde(rename = "runtime.sandboxes.get")]
    SandboxesGet,
    #[serde(rename = "runtime.sandboxes.create")]
    SandboxesCreate,
    #[serde(rename = "runtime.sandboxes.pause")]
    SandboxesPause,
    #[serde(rename = "runtime.sandboxes.resume")]
    SandboxesResume,
    #[serde(rename = "runtime.sandboxes.delete")]
    SandboxesDelete,
    #[serde(rename = "runtime.sandboxes.exec")]
    SandboxesExec,
    #[serde(rename = "runtime.sandboxes.files.read")]
    SandboxesFilesRead,
    #[serde(rename = "runtime.sandboxes.files.write")]
    SandboxesFilesWrite,
    #[serde(rename = "runtime.profiles.list")]
    ProfilesList,
    #[serde(rename = "pilot.info")]
    PilotInfo,
    #[serde(rename = "pilot.host.assess")]
    HostAssess,
    #[serde(rename = "pilot.host.install")]
    HostInstall,
    #[serde(rename = "pilot.host.install.v2")]
    HostInstallManaged,
    #[serde(rename = "fleet.capabilities.v1")]
    FleetCapabilities,
    #[serde(rename = "fleet.preflight.v1")]
    FleetPreflight,
    #[serde(rename = "automatic.capacity.v1")]
    AutomaticCapacity,
}

impl Op {
    pub const ALL: [Self; 18] = [
        Self::Health,
        Self::SandboxesList,
        Self::SandboxesGet,
        Self::SandboxesCreate,
        Self::SandboxesPause,
        Self::SandboxesResume,
        Self::SandboxesDelete,
        Self::SandboxesExec,
        Self::SandboxesFilesRead,
        Self::SandboxesFilesWrite,
        Self::ProfilesList,
        Self::PilotInfo,
        Self::HostAssess,
        Self::HostInstall,
        Self::HostInstallManaged,
        Self::FleetCapabilities,
        Self::FleetPreflight,
        Self::AutomaticCapacity,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Health => "runtime.health",
            Self::SandboxesList => "runtime.sandboxes.list",
            Self::SandboxesGet => "runtime.sandboxes.get",
            Self::SandboxesCreate => "runtime.sandboxes.create",
            Self::SandboxesPause => "runtime.sandboxes.pause",
            Self::SandboxesResume => "runtime.sandboxes.resume",
            Self::SandboxesDelete => "runtime.sandboxes.delete",
            Self::SandboxesExec => "runtime.sandboxes.exec",
            Self::SandboxesFilesRead => "runtime.sandboxes.files.read",
            Self::SandboxesFilesWrite => "runtime.sandboxes.files.write",
            Self::ProfilesList => "runtime.profiles.list",
            Self::PilotInfo => "pilot.info",
            Self::HostAssess => "pilot.host.assess",
            Self::HostInstall => "pilot.host.install",
            Self::HostInstallManaged => "pilot.host.install.v2",
            Self::FleetCapabilities => "fleet.capabilities.v1",
            Self::FleetPreflight => "fleet.preflight.v1",
            Self::AutomaticCapacity => "automatic.capacity.v1",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.as_str() == value)
    }

    pub fn always_human(self) -> bool {
        self == Self::SandboxesDelete
    }

    pub fn accepts_webauthn(self) -> bool {
        matches!(
            self,
            Self::SandboxesCreate
                | Self::SandboxesPause
                | Self::SandboxesResume
                | Self::SandboxesDelete
        )
    }

    pub fn mutates(self) -> bool {
        matches!(
            self,
            Self::SandboxesCreate
                | Self::SandboxesPause
                | Self::SandboxesResume
                | Self::SandboxesDelete
                | Self::SandboxesExec
                | Self::SandboxesFilesWrite
        )
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxId {
    pub sandbox_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub profile_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    pub sandbox_id: String,
    pub argv: Vec<String>,
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileRead {
    pub sandbox_id: String,
    pub path: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileWrite {
    pub sandbox_id: String,
    pub path: String,
    pub data_base64: String,
}

pub fn valid_guest_path(path: &str) -> bool {
    path.len() <= 1024
        && path.strip_prefix('/').is_some_and(|relative| {
            relative
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
        })
        && !path.chars().any(char::is_control)
}

impl FileWrite {
    pub fn bytes(&self) -> Result<Vec<u8>, ErrorCode> {
        if self.data_base64.len() > 4 * MAX_FILE_BYTES.div_ceil(3) {
            return Err(ErrorCode::InvalidParams);
        }
        let bytes = STANDARD
            .decode(&self.data_base64)
            .map_err(|_| ErrorCode::InvalidParams)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ErrorCode::InvalidParams);
        }
        Ok(bytes)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetCandidate {
    pub instance_type: String,
    pub purchase: String,
    pub availability_zones: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<FleetCandidateEndpoint>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FleetCandidateEndpoint {
    pub mode: String,
    pub hostname: String,
    pub public_zone_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Params {
    Empty(Empty),
    Sandbox(SandboxId),
    Create(Create),
    Exec(Exec),
    FileRead(FileRead),
    FileWrite(FileWrite),
    FleetCandidate(FleetCandidate),
    AutomaticCapacity(serde_json::Value),
}

fn decode<T: serde::de::DeserializeOwned>(value: &RawValue) -> Result<T, ErrorCode> {
    serde_json::from_str(value.get()).map_err(|_| ErrorCode::InvalidParams)
}

impl Params {
    pub fn parse(op: Op, value: &RawValue) -> Result<Self, ErrorCode> {
        if !value.get().trim_start().starts_with('{') {
            return Err(ErrorCode::InvalidParams);
        }
        match op {
            Op::SandboxesGet | Op::SandboxesPause | Op::SandboxesResume | Op::SandboxesDelete => {
                let params: SandboxId = decode(value)?;
                if !valid_sandbox_id(&params.sandbox_id) {
                    return Err(ErrorCode::InvalidParams);
                }
                Ok(Self::Sandbox(params))
            }
            Op::SandboxesCreate => {
                let params: Create = decode(value)?;
                if !valid_identifier(&params.profile_id) {
                    return Err(ErrorCode::InvalidParams);
                }
                Ok(Self::Create(params))
            }
            Op::SandboxesExec => {
                let params: Exec = decode(value)?;
                if !valid_sandbox_id(&params.sandbox_id)
                    || params.argv.first().is_none_or(String::is_empty)
                    || params.argv.len() > 64
                    || params
                        .argv
                        .iter()
                        .any(|arg| arg.len() > 4096 || arg.contains('\0'))
                    || params.argv.iter().map(String::len).sum::<usize>() > 16 * 1024
                    || params
                        .timeout_ms
                        .is_some_and(|ms| !(1..=MAX_EXEC_TIMEOUT_MS).contains(&ms))
                {
                    return Err(ErrorCode::InvalidParams);
                }
                Ok(Self::Exec(params))
            }
            Op::SandboxesFilesRead => {
                let params: FileRead = decode(value)?;
                if !valid_sandbox_id(&params.sandbox_id) || !valid_guest_path(&params.path) {
                    return Err(ErrorCode::InvalidParams);
                }
                Ok(Self::FileRead(params))
            }
            Op::SandboxesFilesWrite => {
                let params: FileWrite = decode(value)?;
                if !valid_sandbox_id(&params.sandbox_id) || !valid_guest_path(&params.path) {
                    return Err(ErrorCode::InvalidParams);
                }
                params.bytes()?;
                Ok(Self::FileWrite(params))
            }
            Op::FleetPreflight => {
                let candidate: FleetCandidate = decode(value)?;
                if candidate.instance_type.len() > 32
                    || !valid_identifier(&candidate.instance_type)
                    || !matches!(candidate.purchase.as_str(), "on-demand" | "spot")
                    || !(1..=3).contains(&candidate.availability_zones.len())
                    || candidate
                        .availability_zones
                        .iter()
                        .any(|zone| !valid_identifier(zone))
                    || candidate.endpoint.as_ref().is_some_and(|endpoint| {
                        !matches!(endpoint.mode.as_str(), "managed" | "byo" | "private")
                            || endpoint.hostname.len() > 64
                            || !valid_identifier(&endpoint.hostname)
                            || (endpoint.mode == "byo") != endpoint.public_zone_id.is_some()
                            || endpoint.public_zone_id.as_ref().is_some_and(|zone| {
                                zone.len() > 32 || !zone.starts_with('Z') || !valid_identifier(zone)
                            })
                    })
                {
                    return Err(ErrorCode::InvalidParams);
                }
                Ok(Self::FleetCandidate(candidate))
            }
            Op::AutomaticCapacity if value.get().len() <= 48 * 1024 => {
                Ok(Self::AutomaticCapacity(decode(value)?))
            }
            Op::AutomaticCapacity => Err(ErrorCode::InvalidParams),
            Op::HostInstall | Op::HostInstallManaged => Err(ErrorCode::UnsupportedOp),
            _ => Ok(Self::Empty(decode(value)?)),
        }
    }

    pub fn sandbox_target(&self) -> Option<&str> {
        match self {
            Self::Sandbox(params) => Some(&params.sandbox_id),
            Self::Exec(params) => Some(&params.sandbox_id),
            Self::FileRead(params) => Some(&params.sandbox_id),
            Self::FileWrite(params) => Some(&params.sandbox_id),
            _ => None,
        }
    }

    pub fn sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("v0 params always serialize");
        hex::encode(Sha256::digest(bytes))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApprovalPayload {
    pub op: String,
    pub params_sha256: String,
    pub account_id: String,
    pub pilot_id: String,
    pub expires_at_ms: u64,
    pub nonce: String,
}

impl ApprovalPayload {
    pub fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            "paperplanes.pilot.approval.v0",
            &self.op,
            &self.params_sha256,
            &self.account_id,
            &self.pilot_id,
            self.expires_at_ms,
            &self.nonce,
        ))
        .expect("approval fields always serialize")
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Approval {
    #[serde(flatten)]
    pub payload: ApprovalPayload,
    pub signature: String,
}

impl Approval {
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.payload.signing_bytes()
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebAuthnApproval {
    pub payload: ApprovalPayload,
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ApprovalToken {
    WebAuthn(WebAuthnApproval),
    Ed25519(Approval),
}

impl ApprovalToken {
    pub fn payload(&self) -> &ApprovalPayload {
        match self {
            Self::WebAuthn(approval) => &approval.payload,
            Self::Ed25519(approval) => &approval.payload,
        }
    }
}

/// What the newest backup of a sandbox does not hold.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiskGap {
    pub reason: DiskGapReason,
    /// The disk state that the newest backup has, in Unix milliseconds. None without one.
    pub captured_at_ms: Option<u64>,
    /// Names the disk as it is now. An owner can only accept the gap of this state. None if
    /// the runtime cannot tell it.
    pub disk_state: Option<uuid::Uuid>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskGapReason {
    /// The missing backup is being made.
    InProgress,
    Crashed,
    BackupFailed,
    NotBackedUp,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    #[error("malformed request")]
    InvalidRequest,
    #[error("unknown operation")]
    UnsupportedOp,
    #[error("invalid operation parameters")]
    InvalidParams,
    #[error("operation denied by local policy")]
    Forbidden,
    #[error("request limit reached")]
    RateLimited,
    #[error("sandbox capacity reached")]
    CapacityExceeded,
    #[error("runtime sandbox capacity reached")]
    RuntimeCapacityExceeded,
    #[error("approval required")]
    ApprovalRequired,
    #[error("approval invalid")]
    ApprovalInvalid,
    #[error("approval expired")]
    ApprovalExpired,
    #[error("approval already used")]
    ApprovalReplayed,
    #[error("request deadline elapsed")]
    DeadlineExceeded,
    #[error("console session ended before mutation dispatch")]
    Cancelled,
    #[error("another operation is in progress")]
    Busy,
    #[error("runtime resource missing")]
    NotFound,
    #[error("runtime conflict")]
    RuntimeConflict,
    #[error("runtime request failed")]
    RuntimeUnavailable,
    #[error("runtime response cannot be returned")]
    ResultUnavailable,
    #[error("invalid sandbox type")]
    TypeInvalid,
    #[error("sandbox type version is stale")]
    TypeVersionStale,
    #[error("sandbox type image is unavailable")]
    TypeImageMissing,
    #[error("sandbox type is too large for this host")]
    TypeTooLarge,
    #[error("sandbox type exceeds a server limit")]
    TypeLimitExceeded,
    #[error("sleep settings are not supported by this server version")]
    TypeSleepUnavailable,
    #[error("this sandbox cannot sleep on this server")]
    SleepUnavailable,
    /// An order to give up a sandbox changed nothing, because the sandbox is awake.
    #[error("the sandbox is awake, so it was not given up")]
    SandboxAwake,
    /// An order to give up a sandbox changed nothing, because its last changes are not in
    /// a backup.
    #[error("the last changes of the sandbox are not backed up, so it was not given up")]
    SandboxNotBackedUp(DiskGap),
    /// A delete goes on once the Console has confirmed this copy on the current boot.
    #[error("the sandbox must be confirmed after the restart before it can be deleted")]
    BootConfirmationRequired,
    /// The server has given this copy to another one for good, so nothing is left to confirm.
    #[error("the sandbox was released to another server")]
    PlacementReleased,
    // Why a sandbox stayed awake. `in_use_reason` has the form for the Console.
    #[error("the sandbox works in the background, so it cannot sleep now")]
    InUseBackground,
    #[error("the sandbox has open connections, so it cannot sleep now")]
    InUseConnections,
    #[error("a command or file transfer runs in the sandbox, so it cannot sleep now")]
    InUseBusy,
    #[error("the sandbox is busy, so it cannot sleep now")]
    InUseCpuBusy,
    #[error("the sandbox may still be working, so it cannot sleep now")]
    InUseActivityUnknown,
    #[error("backup storage did not answer, so the sandbox is still asleep")]
    BackupUnavailable,
    #[error("sandbox type catalog is full")]
    TypeTooMany,
    #[error("server internet is off")]
    TypeInternetDisabled,
    #[error("server internet could not be checked")]
    TypeInternetCheckFailed,
    #[error("sandbox type requires an owner passkey")]
    TypeApprovalRequired,
    #[error("sandbox type owner passkey approval is invalid")]
    TypeApprovalInvalid,
    #[error("local service error")]
    Internal,
}

impl ErrorCode {
    /// The refusal of a sleep order for a sandbox in use, by the runtime's reason.
    pub fn sandbox_in_use(reason: &str) -> Option<Self> {
        [
            Self::InUseBackground,
            Self::InUseConnections,
            Self::InUseBusy,
            Self::InUseCpuBusy,
            Self::InUseActivityUnknown,
        ]
        .into_iter()
        .find(|code| code.in_use_reason() == Some(reason))
    }

    /// Hosted sessions get these as the code `sandbox_in_use` with this reason.
    pub fn in_use_reason(self) -> Option<&'static str> {
        Some(match self {
            Self::InUseBackground => "background",
            Self::InUseConnections => "connections",
            Self::InUseBusy => "busy",
            Self::InUseCpuBusy => "cpu_busy",
            Self::InUseActivityUnknown => "activity_unknown",
            _ => return None,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Request {
    pub id: String,
    pub op: String,
    pub params: Box<RawValue>,
    pub deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalToken>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Ok {
        result: Value,
    },
    #[serde(rename = "ok", skip_deserializing)]
    ApprovedReport {
        result: Box<RawValue>,
    },
    Error {
        code: ErrorCode,
    },
    /// An error that also says why. A Console that does not know these fields ignores them.
    #[serde(rename = "error", skip_deserializing)]
    Refused {
        code: ErrorCode,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        filesystem_uuid: Option<String>,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Response {
    pub id: Option<String>,
    #[serde(flatten)]
    pub outcome: Outcome,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromPilot {
    Hello {
        identity: Identity,
        versions: Vec<String>,
        capabilities: Vec<Op>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_ops: Option<Vec<Op>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_profiles: Option<Vec<String>>,
        pilot_version: String,
        #[serde(default, skip_serializing_if = "is_false")]
        cert_renewal: bool,
    },
    CertRenewalRequest {
        request_id: uuid::Uuid,
        csr_pem: String,
    },
    Heartbeat {
        seq: u32,
    },
    Response {
        response: Response,
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromConsole {
    HelloAck {
        version: String,
        #[serde(skip_serializing_if = "is_false")]
        cert_renewal: bool,
    },
    CertRenewalResponse {
        request_id: uuid::Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        cert_chain_pem: Option<String>,
    },
    HeartbeatAck {
        seq: u32,
    },
    Request {
        request: Box<RawValue>,
    },
}

impl<'de> Deserialize<'de> for FromConsole {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            HelloAck,
            CertRenewalResponse,
            HeartbeatAck,
            Request,
        }

        // A struct preserves the raw request JSON so typed decoding can reject
        // duplicate fields instead of collapsing them before approval validation.
        #[derive(Deserialize)]
        struct Wire {
            #[serde(rename = "type")]
            kind: Kind,
            version: Option<String>,
            #[serde(default)]
            cert_renewal: bool,
            request_id: Option<uuid::Uuid>,
            cert_chain_pem: Option<String>,
            seq: Option<u32>,
            request: Option<Box<RawValue>>,
        }

        let wire = Wire::deserialize(deserializer)?;
        match wire.kind {
            Kind::HelloAck => Ok(Self::HelloAck {
                version: wire
                    .version
                    .ok_or_else(|| D::Error::missing_field("version"))?,
                cert_renewal: wire.cert_renewal,
            }),
            Kind::CertRenewalResponse => Ok(Self::CertRenewalResponse {
                request_id: wire
                    .request_id
                    .ok_or_else(|| D::Error::missing_field("request_id"))?,
                cert_chain_pem: wire.cert_chain_pem,
            }),
            Kind::HeartbeatAck => Ok(Self::HeartbeatAck {
                seq: wire.seq.ok_or_else(|| D::Error::missing_field("seq"))?,
            }),
            Kind::Request => Ok(Self::Request {
                request: wire.request.unwrap_or_else(|| RawValue::NULL.to_owned()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_only_adds_fields_to_an_error() {
        let refused = |filesystem_uuid| Response {
            id: Some("one".into()),
            outcome: Outcome::Refused {
                code: ErrorCode::RuntimeConflict,
                reason: "disk_used_before".into(),
                filesystem_uuid,
            },
        };
        let whole = serde_json::to_value(refused(Some("uuid".into()))).unwrap();
        assert_eq!(
            whole,
            serde_json::json!({"id": "one", "status": "error", "code": "runtime_conflict",
                "reason": "disk_used_before", "filesystem_uuid": "uuid"})
        );
        // Whoever does not know the fields reads the same error as before.
        let known: Response = serde_json::from_value(whole).unwrap();
        assert!(matches!(
            known.outcome,
            Outcome::Error {
                code: ErrorCode::RuntimeConflict
            }
        ));
        let short = serde_json::to_string(&refused(None)).unwrap();
        assert!(!short.contains("filesystem_uuid"), "{short}");
    }

    #[test]
    fn delete_parameter_hash_matches_v0_canonical_json() {
        let json: Box<RawValue> =
            serde_json::from_str(r#"{ "sandbox_id": "00000000-0000-0000-0000-000000000001" }"#)
                .unwrap();
        let params = Params::parse(Op::SandboxesDelete, &json).unwrap();
        assert_eq!(
            params.sha256(),
            "214aa73f3b8e4564736374d28ca35b27f686d02a0ebea0b53d0569ecda28b00d"
        );
    }

    #[test]
    fn duplicate_signed_parameters_are_invalid() {
        let json: Box<RawValue> = serde_json::from_str(
            r#"{"sandbox_id":"00000000-0000-0000-0000-000000000001","sandbox_id":"00000000-0000-0000-0000-000000000002"}"#,
        )
        .unwrap();
        assert!(matches!(
            Params::parse(Op::SandboxesDelete, &json),
            Err(ErrorCode::InvalidParams)
        ));
    }

    #[test]
    fn automatic_capacity_requests_have_a_size_limit() {
        let request = |padding: usize| -> Box<RawValue> {
            let value = serde_json::json!({ "action": "status", "x": "y".repeat(padding) });
            serde_json::from_str(&value.to_string()).unwrap()
        };
        assert!(matches!(
            Params::parse(Op::AutomaticCapacity, &request(1024)),
            Ok(Params::AutomaticCapacity(_))
        ));
        assert!(matches!(
            Params::parse(Op::AutomaticCapacity, &request(48 * 1024)),
            Err(ErrorCode::InvalidParams)
        ));
    }
}
