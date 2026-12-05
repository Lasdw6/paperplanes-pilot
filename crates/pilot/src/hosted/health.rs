use pilot_link::HealthReport;
use pilot_proto::MAX_SAFE_JSON_INTEGER;
use serde::Serialize;
use std::{fs, path::Path};

#[derive(Serialize)]
pub(super) struct Capacity {
    total_bytes: u64,
    available_bytes: u64,
}

impl Capacity {
    fn new(total: u64, available: u64) -> Option<Self> {
        (total > 0 && available <= total && total <= MAX_SAFE_JSON_INTEGER).then_some(Self {
            total_bytes: total,
            available_bytes: available,
        })
    }
}

fn disk(path: impl AsRef<Path>) -> Option<Capacity> {
    let stats = fs2::statvfs(path).ok()?;
    Capacity::new(stats.total_space(), stats.available_space())
}

fn memory() -> Option<Capacity> {
    let source = fs::read_to_string("/proc/meminfo").ok()?;
    let bytes = |key: &str| {
        let row = source.lines().find_map(|line| line.strip_prefix(key))?;
        row.split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    };
    Capacity::new(bytes("MemTotal:")?, bytes("MemAvailable:")?)
}

pub(crate) fn report(
    options: HealthReport,
    runtime_up: bool,
    vm_count: Option<u64>,
) -> serde_json::Value {
    let release = fs::read_to_string("/var/lib/paperplanes/release").ok();
    let version = release.as_deref().map(str::trim).filter(|tag| {
        tag.starts_with('v')
            && tag.len() <= 80
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    });
    let sandbox_dir = fs::read_to_string("/var/lib/paperplanes/sandbox-dir").ok();
    let sandbox_dir = sandbox_dir
        .as_deref()
        .map(str::trim)
        .filter(|path| path.starts_with('/'))
        .unwrap_or("/var/lib/paperplanes-sandboxes");
    serde_json::json!({
        "runtime_up": runtime_up,
        "runtime_version": version,
        "vm_count": vm_count,
        "memory": memory(),
        "runtime_disk": disk("/var/lib/paperplanes"),
        "sandbox_disk": disk(sandbox_dir),
        "certificate_expires_at_unix": options.certificate_expires_at_unix,
    })
}
