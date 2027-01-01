use super::worker::Refusal;
use crate::assessment::{self, LabelKey};
use pilot_proto::ErrorCode;
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

/// Lets a later setup tell the owner where a filesystem came from.
pub(super) const LABEL: &str = "paperplanes";
/// The Console shows its own text for each of these.
const DISK_USED_BEFORE: &str = "disk_used_before";
const DISK_UNREADABLE: &str = "disk_unreadable";
const PROBE_LIMIT: usize = 64 * 1024;
const SAMPLE_BYTES: usize = 64 * 1024;
const MIN_DISK_BYTES: u64 = 300 * 1024 * 1024;
const BLKGETDISKSEQ: libc::Ioctl = 0x8008_1280_u32 as libc::Ioctl;

#[derive(Deserialize)]
struct Inventory {
    blockdevices: Vec<Block>,
}

#[derive(Deserialize)]
struct Block {
    kname: String,
    #[serde(rename = "type")]
    kind: String,
    wwn: Option<String>,
    serial: Option<String>,
    tran: Option<String>,
    size: Option<u64>,
    #[serde(rename = "log-sec")]
    logical: Option<u64>,
    #[serde(rename = "phy-sec")]
    physical: Option<u64>,
    ro: Option<bool>,
    rm: Option<bool>,
    rota: Option<bool>,
    fstype: Option<String>,
    mountpoints: Option<Vec<Option<String>>>,
    #[serde(default)]
    children: Vec<Value>,
}

impl Block {
    fn hardware_id(&self) -> Option<&str> {
        self.wwn.as_deref().or(self.serial.as_deref()).filter(|id| {
            (8..=128).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic())
        })
    }

    fn geometry(&self) -> Option<(u64, u64, u64)> {
        let (size, logical, physical) = (self.size?, self.logical?, self.physical?);
        (size >= MIN_DISK_BYTES
            && matches!(logical, 512 | 4096)
            && matches!(physical, 512 | 4096)
            && physical >= logical
            && size % logical == 0)
            .then_some((size, logical, physical))
    }

    /// A drive that the kernel reaches itself. A volume of a RAID controller has no transport,
    /// and a drive in a USB case has its own.
    fn direct(&self) -> bool {
        match self.tran.as_deref() {
            Some("nvme") => true,
            // A spinning disk is too slow for sandboxes.
            Some("sata" | "sas") => self.rota == Some(false),
            _ => false,
        }
    }

    fn candidate(&self) -> bool {
        self.whole() && self.fstype.is_none()
    }

    /// A drive of the right kind without partitions or mounts. It can still hold a filesystem.
    fn whole(&self) -> bool {
        (1..=64).contains(&self.kname.len())
            && self.kname.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && self.kind == "disk"
            && self.direct()
            && self.ro == Some(false)
            && self.rm == Some(false)
            && self.children.is_empty()
            && self
                .mountpoints
                .as_ref()
                .is_some_and(|points| points.iter().all(Option::is_none))
            && self.geometry().is_some()
            && self.hardware_id().is_some()
    }
}

async fn inventory() -> io::Result<Inventory> {
    let (status, stdout) = probe(
        "/usr/bin/lsblk",
        &[
            "--json",
            "--bytes",
            "--tree=KNAME",
            "--output",
            "KNAME,TYPE,WWN,SERIAL,TRAN,SIZE,LOG-SEC,PHY-SEC,RO,RM,ROTA,FSTYPE,MOUNTPOINTS",
        ],
    )
    .await?;
    if status != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&stdout).map_err(io::Error::other)
}

/// The disks that can be offered. Without one, the refusal says when a disk could not be read or
/// was used by Paperplanes before.
pub(super) async fn eligible(report: &Value, key: &LabelKey) -> Result<Vec<Value>, Refusal> {
    let unreadable = |error: io::Error| {
        tracing::warn!(%error, "no disk could be read");
        Refusal::new(ErrorCode::ResultUnavailable, DISK_UNREADABLE)
    };
    let inventory = inventory().await.map_err(unreadable)?;
    let mut eligible = Vec::new();
    let mut unread = None;
    for item in &inventory.blockdevices {
        if !item.candidate()
            || inventory
                .blockdevices
                .iter()
                .filter(|other| other.hardware_id() == item.hardware_id())
                .count()
                != 1
        {
            continue;
        }
        let alias = assessment::device_label(Some(key.bytes()), &item.kname);
        let reported = report["disks"].as_array().and_then(|disks| {
            disks
                .iter()
                .find(|disk| disk["id"] == alias && disk["fit"] == "whole_disk")
        });
        let Some(reported) = reported else {
            continue;
        };
        let mut tries = 0;
        loop {
            match inspect(item, &alias, &reported["model"], key, false).await {
                Ok((evidence, _)) => eligible.push(evidence),
                Err(error) if error.kind() == ErrorKind::InvalidData => {
                    tracing::info!(disk = alias, %error, "disk not offered");
                }
                // The server is busy, or something changed while it was read.
                Err(error) if tries < 3 && error.kind() != ErrorKind::TimedOut => {
                    tracing::info!(disk = alias, %error, "disk could not be read, trying again");
                    tries += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                Err(error) => {
                    tracing::warn!(disk = alias, %error, "disk could not be read");
                    unread = Some(error);
                }
            }
            break;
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
    if !meta.file_type().is_block_device() || mounted(&device)? || configured(&path, meta.rdev())? {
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

async fn inspect(
    item: &Block,
    alias: &str,
    model: &Value,
    key: &LabelKey,
    lock: bool,
) -> io::Result<(Value, File)> {
    let (size, logical, physical) = item.geometry().ok_or(ErrorKind::InvalidData)?;
    let serial = item.hardware_id().ok_or(ErrorKind::InvalidData)?;
    let name = &item.kname;
    let path = Path::new("/dev").join(name);
    let sysfs = Path::new("/sys/class/block").join(name).canonicalize()?;
    if !sysfs.starts_with("/sys/devices")
        || sysfs.starts_with("/sys/devices/virtual")
        || sysfs.join("partition").try_exists()?
        || !directory_empty(&sysfs.join("holders"))?
        || !directory_empty(&sysfs.join("slaves"))?
        || has_partition(&sysfs)?
        || behind_a_controller(&sysfs)?
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    if lock {
        fs2::FileExt::try_lock_exclusive(&opened)?;
    }
    let meta = opened.metadata()?;
    if !meta.file_type().is_block_device() {
        return Err(ErrorKind::InvalidData.into());
    }
    let device = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let sequence = disk_sequence(&opened)?;
    let resolved = Path::new("/sys/dev/block").join(&device).canonicalize()?;
    if resolved != sysfs || mounted(&device)? || configured(&path, meta.rdev())? {
        return Err(ErrorKind::InvalidData.into());
    }
    let path_text = path.to_str().ok_or(ErrorKind::InvalidData)?;
    let (blkid, output) =
        probe("/usr/sbin/blkid", &["-p", "-o", "export", "--", path_text]).await?;
    let (wipefs, signatures) = probe(
        "/usr/sbin/wipefs",
        &[
            "--no-act",
            "--noheadings",
            "--output",
            "TYPE",
            "--",
            path_text,
        ],
    )
    .await?;
    if blkid != 2
        || !output.is_empty()
        || wipefs != 0
        || !signatures.iter().all(u8::is_ascii_whitespace)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let (digest, residue) = sample(&opened, size, logical, key.bytes())?;
    let rechecked = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    if rechecked.metadata()?.rdev() != meta.rdev()
        || disk_sequence(&rechecked)? != sequence
        || disk_sequence(&opened)? != sequence
        || Path::new("/sys/dev/block").join(&device).canonicalize()? != sysfs
        || !directory_empty(&sysfs.join("holders"))?
        || has_partition(&sysfs)?
        || mounted(&device)?
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let identity = identity(serial, (size, logical, physical), key);
    Ok((
        json!({
            "id": alias, "model": model, "size_bytes": size.to_string(),
            "identity_sha256": identity, "sample_sha256": digest,
            "residue": if residue { "unsigned" } else { "clean" },
        }),
        opened,
    ))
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
        item.candidate() && assessment::device_label(Some(key.bytes()), &item.kname) == id
    });
    let item = candidates.next().ok_or(ErrorKind::NotFound)?;
    if candidates.next().is_some()
        || inventory
            .blockdevices
            .iter()
            .filter(|other| other.hardware_id() == item.hardware_id())
            .count()
            != 1
    {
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
    let (current, locked) = inspect(item, id, model, key, true).await?;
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
    super::formatter::make_xfs(&locked, uuid)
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

fn identity(serial: &str, (size, logical, physical): (u64, u64, u64), key: &LabelKey) -> String {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.bytes()));
    context.update(b"paperplanes.datacenter-disk-identity.v1\0");
    context.update(format!("{serial}\0{size}\0{logical}\0{physical}").as_bytes());
    hex::encode(context.sign().as_ref())
}

/// Read-only proof that the approved hardware carries the planned filesystem.
/// `check` also verifies the unmounted filesystem itself.
pub(super) async fn formatted(approved: &Value, key: &LabelKey, check: bool) -> io::Result<()> {
    let inventory = inventory().await?;
    let mut matching = inventory.blockdevices.iter().filter(|item| {
        item.kind == "disk"
            && item
                .hardware_id()
                .zip(item.geometry())
                .is_some_and(|(serial, geometry)| {
                    approved["identity_sha256"] == identity(serial, geometry, key)
                })
    });
    let item = matching.next().ok_or(ErrorKind::NotFound)?;
    if matching.next().is_some() || !item.children.is_empty() {
        return Err(ErrorKind::InvalidData.into());
    }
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
    if status != 0 || devices.lines().collect::<Vec<_>>() != [path] {
        return Err(io::Error::other("The filesystem UUID is not unique"));
    }
    if check {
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

pub(super) async fn mounted_as_approved(uuid: &str) -> io::Result<bool> {
    let (status, found) = probe(
        "/usr/bin/findmnt",
        &[
            "--noheadings",
            "--raw",
            "--mountpoint",
            "/var/lib/paperplanes-sandboxes",
            "--output",
            "FSTYPE,UUID,FSROOT",
        ],
    )
    .await?;
    Ok(status == 0 && found.trim_ascii() == format!("xfs {uuid} /").as_bytes())
}

fn sample(file: &File, size: u64, logical: u64, key: &[u8]) -> io::Result<(String, bool)> {
    let window = SAMPLE_BYTES as u64;
    if !window.is_multiple_of(logical) || size < window * 8 {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; SAMPLE_BYTES];
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut digest = hmac::Context::with_key(&key);
    digest.update(b"paperplanes.datacenter-disk-sample.v1\0");
    digest.update(&size.to_be_bytes());
    digest.update(&logical.to_be_bytes());
    let mut residue = false;
    for offset in [0, size / 4, size / 2, size - size / 4, size - window] {
        let offset = offset / logical * logical;
        file.read_exact_at(&mut bytes, offset)?;
        if offset == 0
            && (bytes.get(510..512) == Some(&[0x55, 0xaa])
                || bytes.get(logical as usize..logical as usize + 8) == Some(b"EFI PART"))
            || (offset == size - window
                && bytes.get((window - logical) as usize..(window - logical) as usize + 8)
                    == Some(b"EFI PART"))
        {
            return Err(ErrorKind::InvalidData.into());
        }
        residue |= bytes.iter().any(|value| *value != 0);
        digest.update(&offset.to_be_bytes());
        digest.update(&bytes);
    }
    Ok((hex::encode(digest.sign().as_ref()), residue))
}

fn disk_sequence(file: &File) -> io::Result<u64> {
    use std::os::fd::AsRawFd;
    let mut sequence = 0u64;
    // BLKGETDISKSEQ writes a single u64 to the supplied output pointer.
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKGETDISKSEQ, &mut sequence) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sequence)
}

fn directory_empty(path: &Path) -> io::Result<bool> {
    Ok(fs::read_dir(path)?.next().transpose()?.is_none())
}

fn has_partition(path: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("partition").try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Some RAID controllers show their volumes with a drive's transport. The kernel still marks them.
fn behind_a_controller(sysfs: &Path) -> io::Result<bool> {
    let device = sysfs.join("device");
    let volume = match fs::read_to_string(device.join("raid_level")) {
        Ok(level) => !matches!(level.trim(), "" | "N/A"),
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    let usb = sysfs
        .iter()
        .any(|part| part.as_encoded_bytes().starts_with(b"usb"));
    Ok(volume || usb || device.join("raid_devices").try_exists()?)
}

fn mounted(device: &str) -> io::Result<bool> {
    let mut checked = HashSet::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let Some((namespace, table)) = mounts(&entry.path(), &checked)? else {
            continue;
        };
        if table
            .lines()
            .any(|line| line.split_ascii_whitespace().nth(2) == Some(device))
        {
            return Ok(true);
        }
        checked.insert(namespace);
    }
    Ok(false)
}

/// The mounts that a process sees and the namespace they belong to. Nothing for a process that has
/// none or whose namespace is already checked.
fn mounts(pid: &Path, checked: &HashSet<PathBuf>) -> io::Result<Option<(PathBuf, String)>> {
    let look = || {
        let namespace = fs::read_link(pid.join("ns/mnt"))?;
        if checked.contains(&namespace) {
            return Ok(None);
        }
        let table = assessment::read(pid.join("mountinfo"), 1024 * 1024)?;
        if fs::read_link(pid.join("ns/mnt"))? != namespace {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Some((namespace, table)))
    };
    let mut tries = 0;
    loop {
        let error: io::Error = match look() {
            Ok(found) => return Ok(found),
            Err(error) => error,
        };
        if no_mount_namespace(pid)? {
            return Ok(None);
        }
        // A process that is ending loses its mounts a moment before it counts as ended.
        tries += 1;
        if tries == 20 {
            tracing::info!(process = %pid.display(), %error, "cannot read the mounts of a process");
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn no_mount_namespace(pid: &Path) -> io::Result<bool> {
    match assessment::read(pid.join("status"), PROBE_LIMIT) {
        Ok(status) => Ok(status.lines().any(|line| {
            line.strip_prefix("Kthread:")
                .is_some_and(|value| value.trim() == "1")
                || line
                    .strip_prefix("State:")
                    .is_some_and(|value| value.trim().starts_with('Z'))
        })),
        Err(error) => match pid.try_exists()? {
            true => Err(error),
            false => Ok(true),
        },
    }
}

fn configured(path: &Path, device: u64) -> io::Result<bool> {
    for file in ["/etc/fstab", "/etc/crypttab", "/proc/swaps"] {
        let config = match assessment::read(file, PROBE_LIMIT) {
            Ok(config) => config,
            Err(error) if file == "/etc/crypttab" && error.kind() == ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        };
        for value in config
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .flat_map(str::split_ascii_whitespace)
        {
            if value.starts_with("/dev/") {
                let entry = PathBuf::from(value);
                if entry == path
                    || entry.metadata().is_ok_and(|meta| {
                        meta.file_type().is_block_device() && meta.rdev() == device
                    })
                {
                    return Ok(true);
                }
            }
        }
    }
    for state in [
        "/sys/kernel/config/target/core",
        "/sys/kernel/config/nvmet/subsystems",
    ] {
        let path = Path::new(state);
        if path.try_exists()? && !directory_empty(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn probe(program: &str, args: &[&str]) -> io::Result<(i32, Vec<u8>)> {
    probe_within(Duration::from_secs(6), program, args).await
}

async fn probe_within(limit: Duration, program: &str, args: &[&str]) -> io::Result<(i32, Vec<u8>)> {
    let mut command = Command::new(program);
    let mut child = command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let output = child.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
    let mut bytes = Vec::new();
    timeout(limit, async {
        output
            .take(PROBE_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > PROBE_LIMIT {
            return Err(ErrorKind::InvalidData.into());
        }
        let code = child.wait().await?.code().ok_or(ErrorKind::Interrupted)?;
        Ok((code, bytes))
    })
    .await
    .map_err(|_| io::Error::from(ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Processes start and end all the time while the disks are checked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_that_is_ending_does_not_fail_the_check() {
        for _ in 0..1500 {
            let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
            let pid = PathBuf::from(format!("/proc/{}", child.id()));
            for _ in 0..40 {
                mounts(&pid, &HashSet::new()).unwrap();
            }
            child.wait().unwrap();
            assert!(mounts(&pid, &HashSet::new()).unwrap().is_none());
        }
    }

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
    fn partitions_are_found_among_plain_sysfs_files() {
        let sysfs = tempfile::tempdir().unwrap();
        fs::write(sysfs.path().join("uevent"), "").unwrap();
        fs::create_dir(sysfs.path().join("queue")).unwrap();
        assert!(!has_partition(sysfs.path()).unwrap());
        fs::create_dir(sysfs.path().join("nvme0n1p1")).unwrap();
        fs::write(sysfs.path().join("nvme0n1p1/partition"), "1").unwrap();
        assert!(has_partition(sysfs.path()).unwrap());
    }

    #[test]
    fn only_solid_state_drives_without_a_controller_are_offered() {
        let offered = |changes: &Value| {
            let mut disk = json!({
                "kname": "sda", "type": "disk", "wwn": "0x5002538f00000001", "serial": "S0000000001",
                "tran": "sata", "size": 960_197_124_096_u64, "log-sec": 512, "phy-sec": 4096,
                "ro": false, "rm": false, "rota": false, "fstype": null, "mountpoints": [null],
            });
            let fields = changes.as_object().unwrap().clone();
            disk.as_object_mut().unwrap().extend(fields);
            serde_json::from_value::<Block>(disk).unwrap().candidate()
        };
        for good in [
            json!({}),
            json!({"tran": "sas"}),
            json!({"wwn": null}),
            json!({"kname": "nvme0n1", "tran": "nvme"}),
            json!({"kname": "nvme0n1", "tran": "nvme", "rota": null}),
        ] {
            assert!(offered(&good), "{good}");
        }
        for bad in [
            json!({"rota": true}),
            json!({"rota": null}),
            json!({"rm": true}),
            json!({"ro": true}),
            json!({"tran": "usb"}),
            json!({"tran": "ata"}),
            json!({"tran": "iscsi"}),
            json!({"tran": "fc"}),
            json!({"tran": null}),
            json!({"wwn": null, "serial": null}),
            json!({"type": "mpath"}),
            json!({"fstype": "mpath_member"}),
            json!({"children": [{"kname": "sda1"}]}),
        ] {
            assert!(!offered(&bad), "{bad}");
        }
    }

    #[test]
    fn a_volume_of_a_raid_controller_is_refused() {
        let sysfs = tempfile::tempdir().unwrap();
        let device = sysfs.path().join("device");
        fs::create_dir(&device).unwrap();
        assert!(!behind_a_controller(sysfs.path()).unwrap());
        fs::write(device.join("raid_level"), "N/A\n").unwrap();
        assert!(!behind_a_controller(sysfs.path()).unwrap());
        fs::write(device.join("raid_level"), "RAID 1(1+0)\n").unwrap();
        assert!(behind_a_controller(sysfs.path()).unwrap());
        fs::remove_file(device.join("raid_level")).unwrap();
        fs::create_dir(device.join("raid_devices")).unwrap();
        assert!(behind_a_controller(sysfs.path()).unwrap());
        let usb = sysfs.path().join("usb2/2-1/host6/block/sdb");
        fs::create_dir_all(&usb).unwrap();
        assert!(behind_a_controller(&usb).unwrap());
    }

    #[test]
    fn sample_distinguishes_residue_and_rejects_backup_gpt() {
        let disk = tempfile::tempfile().unwrap();
        let size = 1024 * 1024;
        disk.set_len(size).unwrap();
        let clean = sample(&disk, size, 4096, &[7; 32]).unwrap();
        assert!(!clean.1);
        disk.write_all_at(b"old unsigned bytes", size / 2).unwrap();
        let marked = sample(&disk, size, 4096, &[7; 32]).unwrap();
        assert!(marked.1);
        assert_ne!(clean.0, marked.0);
        assert_ne!(marked.0, sample(&disk, size, 4096, &[8; 32]).unwrap().0);
        disk.write_all_at(b"EFI PART", size - 4096).unwrap();
        assert!(sample(&disk, size, 4096, &[7; 32]).is_err());
    }

    #[test]
    fn sample_refuses_primary_gpt_mbr_and_short_read() {
        let disk = tempfile::tempfile().unwrap();
        let size = 1024 * 1024;
        assert!(sample(&disk, size, 512, &[7; 32]).is_err());
        disk.set_len(size).unwrap();
        disk.write_all_at(b"EFI PART", 512).unwrap();
        assert!(sample(&disk, size, 512, &[7; 32]).is_err());
        disk.write_all_at(&[0; 8], 512).unwrap();
        disk.write_all_at(&[0x55, 0xaa], 510).unwrap();
        assert!(sample(&disk, size, 512, &[7; 32]).is_err());
    }
}
