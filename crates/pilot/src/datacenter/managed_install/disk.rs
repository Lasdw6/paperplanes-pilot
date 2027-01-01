use super::worker::Refusal;
use crate::assessment::{
    self, LabelKey,
    drive::{
        self, Asker, Block, Device, Examined, Geometry, Refused, inventory, mounted, probe,
        probe_within,
    },
    read,
};
use pilot_proto::ErrorCode;
use ring::hmac;
use serde_json::{Value, json};
#[cfg(target_arch = "x86_64")]
use std::fs::File;
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

/// Lets a later setup tell the owner where a filesystem came from.
pub(super) const LABEL: &str = "paperplanes";
/// The Console shows its own text for each of these.
const DISK_USED_BEFORE: &str = "disk_used_before";
const DISK_UNREADABLE: &str = "disk_unreadable";
/// The reason in the report, and the code of a setup that stops because of it.
const DISK_REFUSED: [(&str, &str); 3] = [
    ("second_controller", "disk_second_controller"),
    ("not_pcie", "disk_not_pcie"),
    ("named_in_settings", "disk_named_in_settings"),
];
const SANDBOXES: &str = "/var/lib/paperplanes-sandboxes";

/// The disks that can be offered. Without one, the refusal gives the reason when there is one that
/// the owner can do something about.
pub(super) async fn eligible(report: &Value, key: &LabelKey) -> Result<Vec<Value>, Refusal> {
    let unreadable = |error: io::Error| {
        tracing::warn!(%error, "no disk could be read");
        Refusal::new(ErrorCode::ResultUnavailable, DISK_UNREADABLE)
    };
    let inventory = inventory().await.map_err(unreadable)?;
    let mut eligible = Vec::new();
    let mut unread = None;
    let reported = report["disks"].as_array().map_or(&[][..], Vec::as_slice);
    let mut reasons: Vec<_> = reported
        .iter()
        .filter_map(|disk| disk["reason"].as_str())
        .collect();
    for item in &inventory.blockdevices {
        if !item.offered(&inventory.blockdevices) {
            continue;
        }
        let alias = assessment::device_label(Some(key.bytes()), &item.kname);
        let Some(reported) = reported
            .iter()
            .find(|disk| disk["id"] == alias && disk["fit"] == "whole_disk")
        else {
            continue;
        };
        match drive::examine(&item.kname, Asker::Setup).await {
            Ok(examined) => eligible.push(evidence(&examined, &alias, &reported["model"], key)),
            Err(Refused::Unreadable(error)) => {
                tracing::warn!(disk = alias, %error, "disk could not be read");
                unread = Some(error);
            }
            Err(refused) => {
                tracing::info!(disk = alias, reason = refused.reason(), "disk not offered");
                reasons.push(refused.reason());
            }
        }
    }
    if eligible.is_empty() {
        if let Some(error) = unread {
            return Err(unreadable(error));
        }
        let mut used = Vec::new();
        for item in inventory.blockdevices.iter().filter(|item| item.whole()) {
            used.extend(used_before(item).await.map_err(unreadable)?);
        }
        if !used.is_empty() {
            let mut refusal = Refusal::new(ErrorCode::RuntimeConflict, DISK_USED_BEFORE);
            // With several of them, one of the names could be taken for the only one.
            refusal.filesystem_uuid = used.pop().filter(|_| used.is_empty());
            return Err(refusal);
        }
        for (reason, refusal) in DISK_REFUSED {
            if reasons.contains(&reason) {
                return Err(Refusal::new(ErrorCode::RuntimeConflict, refusal));
            }
        }
    }
    if eligible.len() > 64 {
        tracing::warn!("too many eligible disks");
        return Err(ErrorCode::ResultUnavailable.into());
    }
    Ok(eligible)
}

/// Why the check of this server found no usable disk, when that is known.
pub(super) async fn explain(report: &Value, key: &LabelKey) -> Result<(), Refusal> {
    let unread = report["errors"]
        .as_array()
        .is_some_and(|errors| errors.iter().any(|error| error["area"] == "disk"));
    if unread {
        return Err(Refusal::new(ErrorCode::ResultUnavailable, DISK_UNREADABLE));
    }
    eligible(report, key).await.map(drop)
}

/// The UUID of a filesystem that an earlier setup made on this disk. Nothing uses the disk now.
async fn used_before(item: &Block) -> io::Result<Option<String>> {
    if item.fstype.as_deref() != Some("xfs") {
        return Ok(None);
    }
    let path = Path::new("/dev").join(&item.kname);
    let meta = fs::symlink_metadata(&path)?;
    let device = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    if !meta.file_type().is_block_device()
        || mounted(&device, Asker::Setup)?
        || drive::configured(&path, meta.rdev())?
    {
        return Ok(None);
    }
    let path = path.to_str().ok_or(ErrorKind::InvalidData)?;
    let (status, found) = probe("/usr/sbin/blkid", &["-p", "-o", "export", "--", path]).await?;
    Ok((status == 0)
        .then(|| made_by_setup(&String::from_utf8_lossy(&found)))
        .flatten())
}

fn made_by_setup(found: &str) -> Option<String> {
    let value = |name: &str| {
        found
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    (value("TYPE") == Some("xfs") && value("LABEL") == Some(LABEL))
        .then(|| uuid::Uuid::parse_str(value("UUID")?).ok())
        .flatten()
        .map(|uuid| uuid.to_string())
}

fn evidence(examined: &Examined, alias: &str, model: &Value, key: &LabelKey) -> Value {
    let (digest, residue) = sample_digest(&examined.sample, examined.geometry, key);
    json!({
        "id": alias, "model": model, "size_bytes": examined.geometry.0.to_string(),
        "identity_sha256": identity(&examined.hardware, examined.geometry, key),
        "sample_sha256": digest,
        "residue": if residue { "unsigned" } else { "clean" },
    })
}

#[cfg(target_arch = "x86_64")]
pub(super) async fn format(
    report: &Value,
    approved: &Value,
    key: &LabelKey,
    journal_intent: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let inventory = inventory().await?;
    let id = approved["id"].as_str().ok_or(ErrorKind::InvalidData)?;
    let mut candidates = inventory.blockdevices.iter().filter(|item| {
        item.offered(&inventory.blockdevices)
            && assessment::device_label(Some(key.bytes()), &item.kname) == id
    });
    let item = candidates.next().ok_or(ErrorKind::NotFound)?;
    if candidates.next().is_some() {
        return Err(ErrorKind::InvalidData.into());
    }
    let model = report["disks"]
        .as_array()
        .and_then(|disks| {
            disks
                .iter()
                .find(|disk| disk["id"] == id && disk["fit"] == "whole_disk")
        })
        .map(|disk| &disk["model"])
        .ok_or(ErrorKind::InvalidData)?;
    // All of this is read from the opened drive, and only this opened drive is formatted.
    let examined = drive::examine_once(&item.kname, Asker::Setup, true).await?;
    let current = evidence(&examined, id, model, key);
    if approved["known_disposable"] != true
        || approved["residue_confirmed"] != (current["residue"] == "unsigned")
        || !same(&current, approved)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let raw_uuid = approved["filesystem_uuid"]
        .as_str()
        .ok_or(ErrorKind::InvalidData)?;
    let uuid = uuid::Uuid::parse_str(raw_uuid).map_err(io::Error::other)?;
    if uuid.to_string() != raw_uuid {
        return Err(ErrorKind::InvalidData.into());
    }
    journal_intent()?;
    let file: &File = &examined.file;
    super::formatter::make_xfs(file, uuid, || {
        drive::still_alone(&examined.device).map_err(io::Error::from)
    })
}

/// The observed disk is the approved one and still holds the same sampled bytes.
pub(super) fn same(observed: &Value, approved: &Value) -> bool {
    [
        "id",
        "model",
        "size_bytes",
        "identity_sha256",
        "sample_sha256",
    ]
    .into_iter()
    .all(|field| observed[field] == approved[field])
}

fn identity(hardware: &str, (size, logical, physical): Geometry, key: &LabelKey) -> String {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.bytes()));
    context.update(b"paperplanes.datacenter-disk-identity.v2\0");
    context.update(format!("{hardware}\0{size}\0{logical}\0{physical}").as_bytes());
    hex::encode(context.sign().as_ref())
}

fn approved_hardware(approved: &Value, device: &Device, hardware: &str, key: &LabelKey) -> bool {
    device
        .geometry()
        .is_some_and(|geometry| approved["identity_sha256"] == identity(hardware, geometry, key))
}

/// Why the approved disk was refused, when that is something the owner can change on the server.
/// The system's settings only count before the format.
pub(super) async fn refusal(
    approved: &Value,
    key: &LabelKey,
    settings: bool,
) -> Option<&'static str> {
    let inventory = inventory().await.ok()?;
    let reason = inventory
        .blockdevices
        .iter()
        .filter(|item| item.kind == "disk")
        .find_map(|item| {
            let (device, hardware) = drive::identify(&item.kname).ok()?;
            if !approved_hardware(approved, &device, &hardware, key) {
                return None;
            }
            let sysfs = Path::new("/sys/class/block").join(&item.kname);
            if let Err(refused) = drive::connection(&sysfs.canonicalize().ok()?) {
                return Some(refused.reason());
            }
            let path = Path::new("/dev").join(&item.kname);
            (settings && drive::configured(&path, device.rdev).unwrap_or(false))
                .then(|| Refused::Named.reason())
        })?;
    DISK_REFUSED
        .into_iter()
        .find_map(|(known, code)| (known == reason).then_some(code))
}

/// How strictly the approved disk is checked before it is mounted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stage {
    /// Right after the format. This also checks the filesystem itself.
    Formatted,
    /// Setup has not finished.
    Setup,
    /// Sandboxes live on it. A second way to the same drive must not take it away from them.
    SetUp,
}

/// Read-only proof that the approved hardware carries the planned filesystem.
pub(super) async fn formatted(approved: &Value, key: &LabelKey, stage: Stage) -> io::Result<()> {
    let inventory = inventory().await?;
    let mut ways = Vec::new();
    let mut unread = None;
    for item in inventory
        .blockdevices
        .iter()
        .filter(|item| item.kind == "disk")
    {
        match drive::identify(&item.kname) {
            Ok((device, hardware)) => {
                if approved_hardware(approved, &device, &hardware, key) {
                    ways.push((item, device.rdev));
                }
            }
            // An empty card reader, for example.
            Err(error) => unread = Some(error),
        }
    }
    let Some(&(item, _)) = ways.first() else {
        return Err(unread.unwrap_or_else(|| ErrorKind::NotFound.into()));
    };
    let alone = drive::connection(
        &Path::new("/sys/class/block")
            .join(&item.kname)
            .canonicalize()?,
    );
    if stage == Stage::SetUp {
        if ways.len() > 1 || matches!(alone, Err(Refused::SecondController)) {
            tracing::warn!("the sandbox drive is now connected more than once");
        }
    } else {
        alone?;
    }
    let allowed = allowed(&ways, stage)?;
    let path = Path::new("/dev").join(&item.kname);
    let path = path.to_str().ok_or(ErrorKind::InvalidData)?;
    let uuid = approved["filesystem_uuid"]
        .as_str()
        .ok_or(ErrorKind::InvalidData)?;
    let (status, found) = probe(
        "/usr/sbin/blkid",
        &["-p", "-o", "export", "-s", "TYPE", "-s", "UUID", "--", path],
    )
    .await?;
    let found = String::from_utf8(found).map_err(io::Error::other)?;
    let has = |wanted: String| found.lines().any(|line| line == wanted);
    if status != 0 || !has("TYPE=xfs".into()) || !has(format!("UUID={uuid}")) {
        return Err(io::Error::other(
            "The planned filesystem is not on this disk",
        ));
    }
    // A second disk with this UUID could be mounted instead of the approved one.
    // This reads every disk, so one slow disk must not fail it at boot.
    let (status, devices) = probe_within(
        Duration::from_secs(30),
        "/usr/sbin/blkid",
        &[
            "-c",
            "/dev/null",
            "-o",
            "device",
            "-t",
            &format!("UUID={uuid}"),
        ],
    )
    .await?;
    let devices = String::from_utf8(devices).map_err(io::Error::other)?;
    let devices = devices
        .lines()
        .map(|device| Ok(fs::metadata(device)?.rdev()))
        .collect::<io::Result<Vec<_>>>()?;
    if status != 0 || devices.is_empty() || !devices.iter().all(|device| allowed.contains(device)) {
        return Err(io::Error::other("The filesystem UUID is not unique"));
    }
    if stage == Stage::Formatted {
        let repair = Command::new("/usr/sbin/xfs_repair")
            .args(["-n", path])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status();
        if !timeout(Duration::from_secs(300), repair).await??.success() {
            return Err(io::Error::other("The filesystem did not pass its check"));
        }
    }
    Ok(())
}

/// The devices that may show the filesystem: the drive, and on a server that is set up also other
/// ways to it and what Linux makes of all ways together.
fn allowed(ways: &[(&Block, u64)], stage: Stage) -> io::Result<Vec<u64>> {
    let mut allowed = Vec::new();
    for (item, device) in ways {
        allowed.push(*device);
        for child in &item.children {
            if child.kind != "mpath" {
                return Err(io::Error::other("The disk is used in another way"));
            }
            allowed.push(fs::metadata(Path::new("/dev").join(&child.kname))?.rdev());
        }
    }
    if stage != Stage::SetUp && allowed.len() != 1 {
        return Err(io::Error::other("The disk is connected more than once"));
    }
    Ok(allowed)
}

/// How the mounted sandbox drive is connected by now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ways {
    One,
    Several,
    /// `multipathd` made its own device, and does so again with one way left. The runtime does not
    /// start on a stacked device.
    Combined,
}

pub(super) fn ways() -> io::Result<Ways> {
    let mounts = read("/proc/self/mountinfo", 1024 * 1024)?;
    let Some(device) = mounts.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace().skip(2);
        let device = fields.next()?;
        (fields.nth(1)? == SANDBOXES).then_some(device)
    }) else {
        return Ok(Ways::One);
    };
    let disk = Path::new("/sys/dev/block").join(device).canonicalize()?;
    if fs::read_dir(disk.join("slaves"))?.next().is_some() {
        return Ok(Ways::Combined);
    }
    Ok(match drive::connection(&disk) {
        Err(Refused::SecondController) => Ways::Several,
        _ => Ways::One,
    })
}

pub(super) async fn mounted_as_approved(uuid: &str) -> io::Result<bool> {
    let (status, found) = probe(
        "/usr/bin/findmnt",
        &[
            "--noheadings",
            "--raw",
            "--mountpoint",
            SANDBOXES,
            "--output",
            "FSTYPE,UUID,FSROOT",
        ],
    )
    .await?;
    Ok(status == 0 && found.trim_ascii() == format!("xfs {uuid} /").as_bytes())
}

/// The sampled bytes as one value, and whether any of them is not zero.
fn sample_digest(
    sample: &[(u64, Vec<u8>)],
    (size, logical, _): Geometry,
    key: &LabelKey,
) -> (String, bool) {
    let mut digest = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.bytes()));
    digest.update(b"paperplanes.datacenter-disk-sample.v1\0");
    digest.update(&size.to_be_bytes());
    digest.update(&logical.to_be_bytes());
    for (offset, bytes) in sample {
        digest.update(&offset.to_be_bytes());
        digest.update(bytes);
    }
    let residue = sample
        .iter()
        .any(|(_, bytes)| bytes.iter().any(|value| *value != 0));
    (hex::encode(digest.sign().as_ref()), residue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_filesystem_that_setup_labelled_was_used_before() {
        let uuid = "0b7ab7a4-6f0c-4f0e-9d0b-6f2b0a4c7d11";
        let found = |label: &str, kind: &str| {
            format!(
                "DEVNAME=/dev/nvme0n1\nLABEL={label}\nUUID={uuid}\nBLOCK_SIZE=512\nTYPE={kind}\n"
            )
        };
        assert_eq!(
            made_by_setup(&found("paperplanes", "xfs")).as_deref(),
            Some(uuid)
        );
        for other in [
            found("data", "xfs"),
            found("paperplanes", "ext4"),
            found("paperplanes2", "xfs"),
        ] {
            assert_eq!(made_by_setup(&other), None);
        }
        assert_eq!(made_by_setup(&format!("UUID={uuid}\nTYPE=xfs\n")), None);
    }

    #[test]
    fn the_sample_digest_covers_the_bytes_the_geometry_and_the_key() {
        let key = LabelKey::example;
        let geometry = (1 << 40, 512, 4096);
        let clean = vec![(0, vec![0; 64]), (4096, vec![0; 64])];
        let mut marked = clean.clone();
        marked[1].1[63] = 1;
        let first = sample_digest(&clean, geometry, &key(7));
        assert!(!first.1);
        assert_eq!(first, sample_digest(&clean, geometry, &key(7)));
        assert!(sample_digest(&marked, geometry, &key(7)).1);
        for other in [
            sample_digest(&marked, geometry, &key(7)),
            sample_digest(&clean, geometry, &key(8)),
            sample_digest(&clean, (1 << 41, 512, 4096), &key(7)),
            sample_digest(&clean, (1 << 40, 4096, 4096), &key(7)),
        ] {
            assert_ne!(first.0, other.0);
        }
    }

    /// The approval is for one drive. Another one in the same slot, or a change on it, is refused.
    #[test]
    fn another_drive_with_the_same_name_is_not_the_approved_one() {
        let key = LabelKey::example(7);
        let geometry = (1 << 40, 512, 4096);
        let seen = |hardware: &str, geometry, byte| {
            let file = tempfile::tempfile().unwrap();
            let examined = Examined::example(file, hardware, geometry, vec![(0, vec![byte; 64])]);
            evidence(&examined, "disk-1", &json!("Model"), &key)
        };
        let approved = seen("eui.0025385b21404321", geometry, 0);
        assert!(same(&seen("eui.0025385b21404321", geometry, 0), &approved));
        for other in [
            seen("eui.0025385b21404322", geometry, 0),
            seen("eui.0025385b21404321", (1 << 41, 512, 4096), 0),
            seen("eui.0025385b21404321", (1 << 40, 4096, 4096), 0),
            seen("eui.0025385b21404321", geometry, 1),
        ] {
            assert!(!same(&other, &approved), "{other}");
        }
    }

    /// `/dev/null` stands for a device number here.
    #[test]
    fn only_a_server_that_is_set_up_may_have_several_ways_to_its_drive() {
        let block = |children: Value| -> Block {
            serde_json::from_value(
                json!({"kname": "nvme0n1", "type": "disk", "children": children}),
            )
            .unwrap()
        };
        let plain = block(json!([]));
        let claimed = block(json!([{"kname": "null", "type": "mpath"}]));
        let partition = block(json!([{"kname": "null", "type": "part"}]));
        for stage in [Stage::Formatted, Stage::Setup, Stage::SetUp] {
            assert_eq!(allowed(&[(&plain, 1)], stage).unwrap(), [1]);
            assert!(allowed(&[(&partition, 1)], stage).is_err());
            let set_up = stage == Stage::SetUp;
            assert_eq!(allowed(&[(&plain, 1), (&plain, 2)], stage).is_ok(), set_up);
            assert_eq!(allowed(&[(&claimed, 1)], stage).is_ok(), set_up);
        }
    }
}
