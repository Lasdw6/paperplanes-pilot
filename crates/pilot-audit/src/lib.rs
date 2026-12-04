use pilot_proto::{ErrorCode, Op};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::Path,
};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Dispatch,
    Complete,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardDecision {
    NotEvaluated,
    Allowed,
    Denied,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCheck {
    NotRequired,
    NotEvaluated,
    Missing,
    Invalid,
    Expired,
    Replayed,
    Verified,
    Consumed,
    Unavailable,
}

#[derive(Serialize)]
pub struct Record<'a> {
    pub event: Event,
    pub account_id: &'a str,
    pub pilot_id: &'a str,
    pub request_id: Option<&'a str>,
    pub op: Option<Op>,
    pub received_at_ms: u64,
    pub guard: GuardDecision,
    pub approval: ApprovalCheck,
    pub error: Option<ErrorCode>,
    pub duration_ms: u64,
}

#[derive(Default, Serialize)]
pub struct IngressCounts {
    pub busy: u32,
    pub message_rate: u32,
    pub policy_rate: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressEvent {
    IngressSummary,
    IngressLimitClosed,
}

#[derive(Serialize)]
pub struct IngressRecord<'a> {
    pub event: IngressEvent,
    pub account_id: &'a str,
    pub pilot_id: &'a str,
    pub recorded_at_ms: u64,
    pub counts: IngressCounts,
}

#[derive(Serialize)]
pub struct HostedRecord<'a> {
    pub event: Event,
    pub account_id: &'a str,
    pub pilot_id: &'a str,
    pub host_id: &'a str,
    pub session_epoch: u64,
    pub request_id: &'a str,
    pub op: &'static str,
    pub customer_key_id: Option<&'a str>,
    pub received_at_ms: u64,
    pub duration_ms: u64,
    pub error: Option<ErrorCode>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKeyEvent {
    ApprovalKeyAddIntent,
    ApprovalKeyAdd,
    ApprovalKeyAddFailed,
    ApprovalKeyRemoveIntent,
    ApprovalKeyRemove,
    ApprovalKeyRemoveFailed,
}

#[derive(Serialize)]
pub struct ApprovalKeyRecord<'a> {
    pub event: ApprovalKeyEvent,
    pub account_id: &'a str,
    pub pilot_id: &'a str,
    pub recorded_at_ms: u64,
    pub change_id: &'a str,
    pub credential_id_sha256: &'a str,
    pub attestation_policy: &'static str,
    pub warning: Option<&'static str>,
}

pub struct Audit {
    file: Option<File>,
}

impl Audit {
    pub fn open(path: Option<&Path>) -> io::Result<Self> {
        let file = path
            .map(|path| {
                let mut options = OpenOptions::new();
                options.create(true).write(true).truncate(false);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                options.open(path)
            })
            .transpose()?;
        Ok(Self { file })
    }

    pub fn record(&mut self, record: &Record<'_>) -> io::Result<()> {
        self.write(record)
    }

    pub fn ingress(&mut self, record: &IngressRecord<'_>) -> io::Result<()> {
        self.write(record)
    }

    pub fn hosted(&mut self, record: &HostedRecord<'_>) -> io::Result<()> {
        self.write(record)
    }

    pub fn approval_key(&mut self, record: &ApprovalKeyRecord<'_>) -> io::Result<()> {
        self.write(record)
    }

    fn write(&mut self, record: &impl Serialize) -> io::Result<()> {
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        if let Some(file) = &mut self.file {
            fs2::FileExt::lock_exclusive(file)?;
            let written = file
                .seek(SeekFrom::End(0))
                .and_then(|_| file.write_all(&line))
                .and_then(|()| file.sync_data());
            let unlocked = fs2::FileExt::unlock(file);
            written.and(unlocked)?;
        }
        let mut stdout = io::stdout().lock();
        stdout.write_all(&line)?;
        stdout.flush()
    }
}
