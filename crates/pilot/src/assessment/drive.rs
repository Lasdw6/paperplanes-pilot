//! Which drives can hold sandboxes. The server check and the setup share these rules, so the
//! check never calls a drive suitable that setup refuses.

use super::read;
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

pub(crate) const COLUMNS: &str =
    "KNAME,TYPE,WWN,SERIAL,TRAN,SIZE,LOG-SEC,PHY-SEC,RO,RM,ROTA,MODEL,FSTYPE,MOUNTPOINTS,FSUSED";
const MIN_BYTES: u64 = 300 * 1024 * 1024;
const CONFIG_LIMIT: usize = 64 * 1024;
/// An NVMe drive without an ID of its own gets one from its long serial number and model.
const ID_LIMIT: usize = 256;
const PROBE_LIMIT: usize = 1024 * 1024;
const SAMPLE_BYTES: usize = 64 * 1024;
const BLKGETDISKSEQ: libc::Ioctl = 0x8008_1280_u32 as libc::Ioctl;
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272_u32 as libc::Ioctl;
const BLKSSZGET: libc::Ioctl = 0x1268_u32 as libc::Ioctl;
const BLKPBSZGET: libc::Ioctl = 0x127b_u32 as libc::Ioctl;

/// Why a drive cannot be used for sandboxes.
#[derive(Debug)]
pub(crate) enum Refused {
    /// Something uses it, or it is not empty.
    Used,
    /// The system's settings name it, or name a device that is missing and could be this one.
    Named,
    SecondController,
    NotPcie,
    Unreadable(io::Error),
}

impl Refused {
    /// The reason in the report. The Console has a text for each of these.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Used => "device_unverified",
            Self::Named => "named_in_settings",
            Self::SecondController => "second_controller",
            Self::NotPcie => "not_pcie",
            Self::Unreadable(_) => "unreadable",
        }
    }
}

impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        Self::Unreadable(error)
    }
}

impl From<Refused> for io::Error {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Unreadable(error) => error,
            other => Self::new(ErrorKind::InvalidData, other.reason()),
        }
    }
}

/// An opened block device. The kernel gives every disk that appears its own sequence number, so
/// another drive that takes over the name is never equal.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Device {
    pub(crate) rdev: u64,
    sequence: u64,
    size: u64,
    logical_sector: u32,
    physical_sector: u32,
}

impl Device {
    pub(crate) fn read(file: &File) -> io::Result<Self> {
        let info = file.metadata()?;
        if !info.file_type().is_block_device() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Self {
            rdev: info.rdev(),
            sequence: ioctl(file, BLKGETDISKSEQ)?,
            size: ioctl(file, BLKGETSIZE64)?,
            logical_sector: ioctl(file, BLKSSZGET)?,
            physical_sector: ioctl(file, BLKPBSZGET)?,
        })
    }

    fn number(&self) -> String {
        format!("{}:{}", libc::major(self.rdev), libc::minor(self.rdev))
    }

    pub(crate) fn geometry(&self) -> Option<Geometry> {
        geometry(
            self.size,
            self.logical_sector.into(),
            self.physical_sector.into(),
        )
    }
}

fn ioctl<T: Default>(file: &File, request: libc::Ioctl) -> io::Result<T> {
    let mut output = T::default();
    // Each of the fixed block read ioctls writes its known unsigned integer type.
    if unsafe { libc::ioctl(file.as_raw_fd(), request, &mut output) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(output)
}

/// Size, logical sector and physical sector in bytes.
pub(crate) type Geometry = (u64, u64, u64);

fn geometry(size: u64, logical: u64, physical: u64) -> Option<Geometry> {
    (size >= MIN_BYTES
        && matches!(logical, 512 | 4096)
        && matches!(physical, 512 | 4096)
        && physical >= logical
        && size.is_multiple_of(logical))
    .then_some((size, logical, physical))
}

#[derive(Deserialize)]
pub(crate) struct Inventory {
    pub(crate) blockdevices: Vec<Block>,
}

#[derive(Deserialize)]
pub(crate) struct Block {
    pub(crate) kname: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    wwn: Option<String>,
    pub(crate) serial: Option<String>,
    pub(crate) tran: Option<String>,
    pub(crate) size: Option<u64>,
    #[serde(rename = "log-sec")]
    logical: Option<u64>,
    #[serde(rename = "phy-sec")]
    physical: Option<u64>,
    pub(crate) ro: Option<bool>,
    rm: Option<bool>,
    pub(crate) rota: Option<bool>,
    pub(crate) model: Option<String>,
    pub(crate) fstype: Option<String>,
    pub(crate) mountpoints: Option<Vec<Option<String>>>,
    pub(crate) fsused: Option<u64>,
    #[serde(default)]
    pub(crate) children: Vec<Block>,
}

impl Block {
    pub(crate) fn hardware_id(&self) -> Option<&str> {
        self.wwn.as_deref().or(self.serial.as_deref()).filter(|id| {
            (8..=ID_LIMIT).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic())
        })
    }

    fn geometry(&self) -> Option<Geometry> {
        geometry(self.size?, self.logical?, self.physical?)
    }

    /// A drive that the kernel reaches itself. A volume of a RAID controller has no transport,
    /// and a drive in a USB case has its own.
    fn direct(&self) -> bool {
        match self.tran.as_deref() {
            // How the drive is connected is looked at later, with a reason of its own.
            _ if self.kname.starts_with("nvme") => true,
            // A spinning disk is too slow for sandboxes.
            Some("sata" | "sas") => self.rota == Some(false),
            _ => false,
        }
    }

    fn candidate(&self) -> bool {
        self.whole() && self.fstype.is_none()
    }

    /// A drive of the right kind without partitions or mounts. It can still hold a filesystem.
    pub(crate) fn whole(&self) -> bool {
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

    /// Whether setup can offer this drive, as far as the list of drives tells. Two drives with
    /// one serial number cannot be told apart, or are two ways to the same drive.
    pub(crate) fn offered(&self, all: &[Block]) -> bool {
        self.candidate()
            && all
                .iter()
                .filter(|other| other.hardware_id() == self.hardware_id())
                .count()
                == 1
    }
}

#[cfg(test)]
impl Examined {
    pub(crate) fn example(
        file: File,
        hardware: &str,
        geometry: Geometry,
        sample: Vec<(u64, Vec<u8>)>,
    ) -> Self {
        Self {
            file,
            device: Device {
                rdev: 0,
                sequence: 1,
                size: geometry.0,
                logical_sector: geometry.1 as u32,
                physical_sector: geometry.2 as u32,
            },
            hardware: hardware.into(),
            geometry,
            sample,
        }
    }
}

/// The list of drives. The check and the setup read it with the same limits.
pub(crate) async fn list() -> io::Result<Vec<u8>> {
    let (status, bytes) = probe(
        "/usr/bin/lsblk",
        &["--json", "--bytes", "--tree=KNAME", "--output", COLUMNS],
    )
    .await?;
    if status != 0 {
        return Err(io::Error::other("lsblk failed"));
    }
    Ok(bytes)
}

pub(crate) async fn inventory() -> io::Result<Inventory> {
    serde_json::from_slice(&list().await?).map_err(io::Error::other)
}

pub(crate) struct Examined {
    pub(crate) file: File,
    pub(crate) device: Device,
    pub(crate) hardware: String,
    pub(crate) geometry: Geometry,
    /// A spot check of the bytes at five places. It does not show that the rest is empty.
    pub(crate) sample: Vec<(u64, Vec<u8>)>,
}

/// The check runs in a service that may not look into other processes, so it only sees its own mounts.
/// A mounted filesystem also has a signature, which the check does find. Setup looks at all mounts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Asker {
    Check,
    Setup,
}

/// Whether setup can take this drive. The check and the setup both ask here. A busy server gets
/// three more tries.
pub(crate) async fn examine(name: &str, asker: Asker) -> Result<Examined, Refused> {
    let mut tries = 0;
    loop {
        match examine_once(name, asker, false).await {
            Err(Refused::Unreadable(error))
                if tries < 3
                    && !matches!(
                        error.kind(),
                        ErrorKind::InvalidData
                            | ErrorKind::TimedOut
                            | ErrorKind::NotFound
                            | ErrorKind::PermissionDenied
                    ) =>
            {
                tracing::info!(%error, "a drive could not be read, trying again");
                tries += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            result => return result,
        }
    }
}

pub(crate) async fn examine_once(
    name: &str,
    asker: Asker,
    lock: bool,
) -> Result<Examined, Refused> {
    let path = Path::new("/dev").join(name);
    let sysfs = Path::new("/sys/class/block").join(name).canonicalize()?;
    stands_alone(&sysfs)?;
    let file = open(&path)?;
    if lock {
        fs2::FileExt::try_lock_exclusive(&file)?;
    }
    let device = Device::read(&file)?;
    let geometry = device.geometry().ok_or(Refused::Used)?;
    let free = || {
        if mounted(&device.number(), asker)? {
            return Err(Refused::Used);
        }
        if configured(&path, device.rdev)? {
            return Err(Refused::Named);
        }
        Ok(())
    };
    free()?;
    let hardware = hardware(&sysfs, &device)?;
    let name = path
        .to_str()
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?;
    let (blkid, found) = probe("/usr/sbin/blkid", &["-p", "-o", "export", "--", name]).await?;
    if blkid != 2 || !found.is_empty() {
        return Err(Refused::Used);
    }
    // With --no-act, wipefs only lists the signatures that it knows.
    let (wipefs, signatures) = probe(
        "/usr/sbin/wipefs",
        &["--no-act", "--noheadings", "--output", "TYPE", "--", name],
    )
    .await?;
    if wipefs != 0 {
        return Err(io::Error::other("wipefs failed").into());
    }
    if !signatures.iter().all(u8::is_ascii_whitespace) {
        return Err(Refused::Used);
    }
    let sample = sample(&file, geometry)?;
    // The tools used the name. This shows that it still means the opened drive.
    if Device::read(&open(&path)?)? != device
        || Device::read(&file)? != device
        || self::hardware(&sysfs, &device)? != hardware
    {
        return Err(changed().into());
    }
    stands_alone(&sysfs)?;
    free()?;
    Ok(Examined {
        file,
        device,
        hardware,
        geometry,
        sample,
    })
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn changed() -> io::Error {
    io::Error::other("the drive changed while it was read")
}

/// The opened drive and its hardware ID, whatever is on it.
pub(crate) fn identify(name: &str) -> io::Result<(Device, String)> {
    let device = Device::read(&open(&Path::new("/dev").join(name))?)?;
    let sysfs = Path::new("/sys/class/block").join(name).canonicalize()?;
    let hardware = hardware(&sysfs, &device)?;
    Ok((device, hardware))
}

/// The hardware ID that the kernel read from the opened drive itself. Lists made by other
/// programs can still describe the drive that had this name before.
fn hardware(sysfs: &Path, device: &Device) -> io::Result<String> {
    let same = || {
        Ok::<_, io::Error>(
            Path::new("/sys/dev/block")
                .join(device.number())
                .canonicalize()?
                == sysfs
                && read(sysfs.join("diskseq"), 64)?.trim() == device.sequence.to_string(),
        )
    };
    if !same()? {
        return Err(changed());
    }
    let id = kernel_id(sysfs)?;
    if !same()? {
        return Err(changed());
    }
    Ok(id)
}

fn kernel_id(sysfs: &Path) -> io::Result<String> {
    for file in ["wwid", "device/wwid"] {
        let id = match read(sysfs.join(file), 4096) {
            Ok(text) => text.split_whitespace().collect::<Vec<_>>().join("_"),
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if (8..=ID_LIMIT).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Ok(id);
        }
    }
    Err(io::Error::new(
        ErrorKind::NotFound,
        "the drive has no hardware ID",
    ))
}

fn sample(file: &File, (size, logical, _): Geometry) -> Result<Vec<(u64, Vec<u8>)>, Refused> {
    let window = SAMPLE_BYTES as u64;
    let mut found = Vec::new();
    for offset in [0, size / 4, size / 2, size - size / 4, size - window] {
        let offset = offset / logical * logical;
        let mut bytes = vec![0; SAMPLE_BYTES];
        file.read_exact_at(&mut bytes, offset)?;
        let header = |at: u64| bytes.get(at as usize..at as usize + 8) == Some(b"EFI PART");
        if offset == 0 && (bytes.get(510..512) == Some(&[0x55, 0xaa]) || header(logical))
            || offset == size - window && header(window - logical)
        {
            return Err(Refused::Used);
        }
        found.push((offset, bytes));
    }
    Ok(found)
}

/// Whether nothing is built on this drive, and the drive is not built on something else.
fn stands_alone(sysfs: &Path) -> Result<(), Refused> {
    if !sysfs.starts_with("/sys/devices") {
        return Err(Refused::Used);
    }
    connection(sysfs)?;
    if unused_hardware(sysfs)? {
        Ok(())
    } else {
        Err(Refused::Used)
    }
}

/// Nothing may have changed since the drive was examined. Asked again right before the first write.
pub(crate) fn still_alone(device: &Device) -> Result<(), Refused> {
    stands_alone(
        &Path::new("/sys/dev/block")
            .join(device.number())
            .canonicalize()?,
    )
}

/// Whether there is only one way to this drive, straight from this server.
pub(crate) fn connection(sysfs: &Path) -> Result<(), Refused> {
    let nvme = sysfs
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"nvme"));
    if nvme {
        return one_controller(&controllers(sysfs, Path::new("/sys/class/nvme-subsystem"))?);
    }
    if sysfs.starts_with("/sys/devices/virtual") {
        return Err(Refused::Used);
    }
    Ok(())
}

/// With more than one controller there are several ways to the drive, and something else could use
/// the other one.
fn one_controller(controllers: &[PathBuf]) -> Result<(), Refused> {
    let [controller] = controllers else {
        return Err(Refused::SecondController);
    };
    if read(controller.join("transport"), 64)?.trim() != "pcie" {
        return Err(Refused::NotPcie);
    }
    Ok(())
}

/// Every controller of the NVMe subsystem that this drive belongs to. Linux shows the drive below
/// the subsystem when it uses several ways to it itself. Otherwise the drive is below its own
/// controller, and only the subsystem knows the others.
fn controllers(sysfs: &Path, subsystems: &Path) -> io::Result<Vec<PathBuf>> {
    let missing = |what| io::Error::new(ErrorKind::NotFound, what);
    let parent = sysfs
        .parent()
        .ok_or_else(|| missing("the drive has no controller"))?;
    let members = |subsystem: &Path| -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(subsystem)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("nvme"))
                .is_some_and(|number| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                found.push(entry.path().canonicalize()?);
            }
        }
        Ok(found)
    };
    let found = if parent
        .parent()
        .is_some_and(|above| above.ends_with("nvme-subsystem"))
    {
        members(parent)?
    } else {
        let mut own = None;
        for entry in fs::read_dir(subsystems)? {
            let found = members(&entry?.path().canonicalize()?)?;
            if found.iter().any(|controller| controller == parent) && own.replace(found).is_some() {
                return Err(missing("the controller is in two subsystems"));
            }
        }
        own.ok_or_else(|| missing("the drive's NVMe subsystem is not known"))?
    };
    if found.is_empty() {
        return Err(missing("the drive's NVMe controller is not known"));
    }
    Ok(found)
}

fn unused_hardware(sysfs: &Path) -> io::Result<bool> {
    Ok(!sysfs.join("partition").try_exists()?
        && directory_empty(&sysfs.join("holders"))?
        && directory_empty(&sysfs.join("slaves"))?
        && !has_partition(sysfs)?
        && !behind_a_controller(sysfs)?)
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

/// Whether the system's settings name this drive, or the server offers drives to other servers.
pub(crate) fn configured(path: &Path, device: u64) -> io::Result<bool> {
    for names in &NAMES {
        let config = match read(names.file, CONFIG_LIMIT) {
            Ok(config) => config,
            Err(error) if names.file == "/etc/crypttab" && error.kind() == ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        };
        for entry in named(&config, names) {
            if could_be(&entry, path, device)? {
                return Ok(true);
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

/// What such a file says about devices. Mount points, notes behind an entry and all other fields are
/// not read, because they can hold any text.
struct Names {
    file: &'static str,
    source: usize,
    /// A key can also be on a device of its own.
    key: Option<usize>,
    options: Option<usize>,
    /// The options whose value is a device.
    devices: &'static [&'static str],
}

const NAMES: [Names; 3] = [
    Names {
        file: "/etc/fstab",
        source: 0,
        key: None,
        options: Some(3),
        devices: &[
            "logdev",
            "rtdev",
            "journal_path",
            "jdev",
            "device",
            "x-systemd.requires",
        ],
    },
    Names {
        file: "/etc/crypttab",
        source: 1,
        key: Some(2),
        options: Some(3),
        devices: &["header"],
    },
    Names {
        file: "/proc/swaps",
        source: 0,
        key: None,
        options: None,
        devices: &[],
    },
];

/// The paths in such a file that can mean a device.
fn named(config: &str, names: &Names) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for line in config.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.first().is_none_or(|field| field.starts_with('#')) {
            continue;
        }
        let field = |index: Option<usize>| index.and_then(|index| fields.get(index).copied());
        let options = field(names.options)
            .unwrap_or_default()
            .split(',')
            .filter_map(|option| option.split_once('='))
            .filter_map(|(name, value)| names.devices.contains(&name).then_some(value));
        found.extend(
            [field(Some(names.source)), field(names.key)]
                .into_iter()
                .flatten()
                .chain(options)
                .map(unescape)
                .filter(|path| path.starts_with(b"/"))
                .map(path_of),
        );
    }
    found
}

fn path_of(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes).into()
}

/// A space in such a path is written as `\040`, and other special characters the same way.
fn unescape(field: &str) -> Vec<u8> {
    let bytes = field.as_bytes();
    let mut plain = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let octal = (bytes[at] == b'\\')
            .then(|| field.get(at + 1..at + 4))
            .flatten()
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        plain.push(octal.unwrap_or(bytes[at]));
        at += if octal.is_some() { 4 } else { 1 };
    }
    plain
}

/// A name that leads nowhere now can still be meant for this drive.
fn could_be(entry: &Path, path: &Path, device: u64) -> io::Result<bool> {
    if entry == path {
        return Ok(true);
    }
    match entry.metadata() {
        Ok(meta) => Ok(meta.file_type().is_block_device() && meta.rdev() == device
            || entry.canonicalize()? == path),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(if entry.starts_with("/dev") {
            !never_a_drive(entry)
        } else {
            entry.symlink_metadata().is_ok()
        }),
        // A folder or file that only its owner may see, for example one that is mounted elsewhere.
        Err(error)
            if !entry.starts_with("/dev")
                && matches!(
                    error.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::NotADirectory
                ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Whether a missing name in `/dev` cannot mean an empty drive.
fn never_a_drive(entry: &Path) -> bool {
    let folders = [
        // Named after a filesystem or partition, which an empty drive does not have.
        "/dev/disk/by-uuid",
        "/dev/disk/by-label",
        "/dev/disk/by-partuuid",
        "/dev/disk/by-partlabel",
        "/dev/mapper",
        // Not for devices.
        "/dev/shm",
        "/dev/pts",
        "/dev/mqueue",
        "/dev/hugepages",
    ];
    // RAID and LVM volumes, and the names that they give their members.
    let volumes: [&[u8]; 4] = [
        b"/dev/md",
        b"/dev/disk/by-id/md-",
        b"/dev/disk/by-id/dm-",
        b"/dev/disk/by-id/lvm-",
    ];
    // Optical and floppy drives, and disks in memory or in a file.
    let others = [
        "sr", "cdrom", "cdrw", "dvd", "dvdrw", "scd", "fd", "floppy", "loop", "ram", "zram",
    ];
    let bytes = entry.as_os_str().as_encoded_bytes();
    folders.iter().any(|folder| entry.starts_with(folder))
        || volumes.iter().any(|start| bytes.starts_with(start))
        || entry
            .strip_prefix("/dev")
            .ok()
            .and_then(Path::to_str)
            .is_some_and(|name| {
                others.contains(&name.trim_end_matches(|digit: char| digit.is_ascii_digit()))
            })
}

pub(crate) fn mounted(device: &str, asker: Asker) -> io::Result<bool> {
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
        let pid = entry.path();
        if asker == Asker::Check
            && fs::read_link(pid.join("ns/mnt"))
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
        {
            continue;
        }
        let Some((namespace, table)) = mounts(&pid, &checked)? else {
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
        let table = read(pid.join("mountinfo"), 1024 * 1024)?;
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
    match read(pid.join("status"), PROBE_LIMIT) {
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

pub(crate) async fn probe(program: &str, args: &[&str]) -> io::Result<(i32, Vec<u8>)> {
    probe_within(Duration::from_secs(6), program, args).await
}

pub(crate) async fn probe_within(
    limit: Duration,
    program: &str,
    args: &[&str],
) -> io::Result<(i32, Vec<u8>)> {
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
    use serde_json::{Value, json};

    fn drive(changes: &Value) -> Block {
        let mut disk = json!({
            "kname": "sda", "type": "disk", "wwn": "0x5002538f00000001", "serial": "S0000000001",
            "tran": "sata", "size": 960_197_124_096_u64, "log-sec": 512, "phy-sec": 4096,
            "ro": false, "rm": false, "rota": false, "fstype": null, "mountpoints": [null],
        });
        let fields = changes.as_object().unwrap().clone();
        disk.as_object_mut().unwrap().extend(fields);
        serde_json::from_value(disk).unwrap()
    }

    #[test]
    fn only_solid_state_drives_without_a_controller_are_offered() {
        let offered = |changes: &Value| {
            let all = [drive(changes)];
            all[0].offered(&all)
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
            json!({"children": [{"kname": "sda1", "type": "part"}]}),
        ] {
            assert!(!offered(&bad), "{bad}");
        }
    }

    #[test]
    fn two_drives_with_one_serial_number_are_not_offered() {
        let other = json!({"kname": "sdb", "wwn": "0x5002538f00000002"});
        let all = [drive(&json!({})), drive(&other)];
        assert!(all.iter().all(|item| item.offered(&all)));
        let all = [drive(&json!({})), drive(&json!({"kname": "sdb"}))];
        assert!(!all.iter().any(|item| item.offered(&all)));
    }

    #[test]
    fn a_drive_that_something_uses_does_not_stand_alone() {
        let sysfs = tempfile::tempdir().unwrap();
        let path = sysfs.path();
        fs::write(path.join("uevent"), "").unwrap();
        for folder in ["holders", "slaves", "queue"] {
            fs::create_dir(path.join(folder)).unwrap();
        }
        assert!(unused_hardware(path).unwrap());
        for used in [
            "holders/md0",
            "slaves/sda2",
            "nvme0n1p1/partition",
            "partition",
        ] {
            let used = path.join(used);
            fs::create_dir_all(used.parent().unwrap()).unwrap();
            fs::write(&used, "1").unwrap();
            assert!(!unused_hardware(path).unwrap(), "{}", used.display());
            fs::remove_file(used).unwrap();
        }
        assert!(unused_hardware(path).unwrap());
        fs::remove_dir(path.join("holders")).unwrap();
        assert!(unused_hardware(path).is_err());
        for elsewhere in ["/sys/devices/virtual/block/dm-0", "/tmp/sda"] {
            let refused = stands_alone(Path::new(elsewhere)).unwrap_err();
            assert_eq!(refused.reason(), "device_unverified");
        }
    }

    /// The same two layouts as in Linux: below the subsystem when Linux handles several ways itself,
    /// and below the controller when it does not.
    #[test]
    fn an_nvme_drive_needs_exactly_one_pcie_controller() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let class = root.join("class/nvme-subsystem");
        fs::create_dir_all(&class).unwrap();
        let link = std::os::unix::fs::symlink::<PathBuf, PathBuf>;
        let subsystem = |number: u32| {
            let name = format!("nvme-subsys{number}");
            let path = root.join("virtual/nvme-subsystem").join(&name);
            fs::create_dir_all(&path).unwrap();
            link(path.clone(), class.join(name)).unwrap();
            path
        };
        let attach = |subsystem: &Path, name: &str, transport: &str| {
            let controller = root.join("pci0000:00").join(name);
            fs::create_dir_all(&controller).unwrap();
            fs::write(controller.join("transport"), format!("{transport}\n")).unwrap();
            link(controller.clone(), subsystem.join(name)).unwrap();
            controller
        };
        let (mine, other) = (subsystem(0), subsystem(1));
        let shared = mine.join("nvme0n1");
        fs::create_dir_all(&shared).unwrap();
        let first = attach(&mine, "nvme0", "pcie");
        let direct = first.join("nvme0n1");
        fs::create_dir(&direct).unwrap();
        attach(&other, "nvme1", "pcie");
        let state = |drive: &Path| {
            match controllers(drive, &class).map_err(Refused::from) {
                Ok(found) => one_controller(&found).err(),
                Err(refused) => Some(refused),
            }
            .map(|refused| refused.reason())
        };

        for drive in [&shared, &direct] {
            assert_eq!(state(drive), None, "{}", drive.display());
        }
        // The second controller shows no drive of its own, so only the subsystem tells.
        let second = attach(&mine, "nvme12", "pcie");
        for drive in [&shared, &direct] {
            assert_eq!(
                state(drive),
                Some("second_controller"),
                "{}",
                drive.display()
            );
        }
        fs::remove_dir_all(&second).unwrap();
        for drive in [&shared, &direct] {
            assert_eq!(state(drive), Some("unreadable"), "{}", drive.display());
        }
        fs::remove_file(mine.join("nvme12")).unwrap();
        fs::write(first.join("transport"), "tcp\n").unwrap();
        for drive in [&shared, &direct] {
            assert_eq!(state(drive), Some("not_pcie"), "{}", drive.display());
        }
        fs::remove_file(first.join("transport")).unwrap();
        for drive in [&shared, &direct] {
            assert_eq!(state(drive), Some("unreadable"), "{}", drive.display());
        }
        fs::remove_file(mine.join("nvme0")).unwrap();
        for drive in [&shared, &direct] {
            assert_eq!(state(drive), Some("unreadable"), "{}", drive.display());
        }
        fs::remove_dir_all(&class).unwrap();
        assert_eq!(state(&direct), Some("unreadable"));
    }

    #[test]
    fn settings_that_name_a_drive_or_could_mean_it_are_found() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path().canonicalize().unwrap();
        let drive = folder.join("drive");
        fs::write(&drive, "").unwrap();
        for (name, target) in [("with space", &drive), ("gone", &folder.join("missing"))] {
            std::os::unix::fs::symlink(target, folder.join(name)).unwrap();
        }
        let here = folder.to_str().unwrap();
        let [fstab, crypttab, _] = &NAMES;
        let names = |config: &str, kind: &Names| {
            named(config, kind)
                .iter()
                .any(|entry| could_be(entry, &drive, 0).unwrap())
        };
        for bad in [
            format!("{here}/drive /data xfs defaults 0 0"),
            format!("{here}/with\\040space /data xfs defaults 0 0"),
            format!("  {here}/gone /data xfs defaults 0 0"),
            "/dev/disk/by-id/ata-MODEL\\040X_1 /data xfs defaults 0 0".into(),
            "/dev/nosuch0n1 /data xfs defaults 0 0".into(),
            "/dev/nosuch0n1p1 /data xfs defaults 0 0".into(),
            "UUID=1 /data xfs logdev=/dev/nosuch0n1,noauto 0 0".into(),
            "UUID=1 /data ext4 journal_path=/dev/nosuch\\0401 0 0".into(),
            "UUID=1 /data btrfs noauto,device=/dev/nosuch0n1 0 0 # two drives".into(),
            "UUID=1 /data xfs x-systemd.requires=/dev/disk/by-id/ata-GONE".into(),
        ] {
            assert!(names(&bad, fstab), "{bad}");
        }
        for good in [
            format!("# {here}/drive /data xfs defaults 0 0"),
            format!("{here}/with\\040spaces /data none bind 0 0"),
            "LABEL=cloudimg-rootfs / ext4 discard,errors=remount-ro 0 1".into(),
            "UUID=3E2F-1A /boot/efi vfat umask=0077 0 1".into(),
            "/dev/disk/by-uuid/0b7ab7a4 /data xfs defaults 0 0".into(),
            "/dev/mapper/vg-gone /data xfs defaults 0 0".into(),
            "/dev/md127 /data xfs defaults 0 0".into(),
            "/swap.img none swap sw 0 0".into(),
            "LABEL=cloudimg-rootfs / ext4 defaults 0 1 # was /dev/nosuch0n1".into(),
            "LABEL=cloudimg-rootfs / ext4 defaults # old=/dev/nosuch0n1,logdev=/dev/nosuch0n1"
                .into(),
            "tmpfs /dev/shm/nosuch tmpfs nofail,size=1G 0 0".into(),
            "/dev/shm/nosuch /data none bind,nofail 0 0".into(),
            "/drive/nosuch /data none bind,x-systemd.requires-mounts-for=/dev/shm/nosuch 0 0"
                .into(),
            "10.0.0.2:/dev/nosuch0n1 /data nfs4 _netdev,nofail 0 0".into(),
            "//files/dev /data cifs credentials=/dev/nosuch,uid=0 0 0".into(),
            "user@host:/dev /data fuse.sshfs noauto,IdentityFile=/dev/nosuch 0 0".into(),
            "overlay /data overlay lowerdir=/dev/nosuch,upperdir=/u,workdir=/w 0 0".into(),
            "/dev/cdrom /media/cdrom udf,iso9660 user,noauto 0 0".into(),
            "/dev/sr9 /media/cdrom0 udf,iso9660 user,noauto 0 0".into(),
            "/dev/fd9 /media/floppy0 auto rw,user,noauto 0 0".into(),
            "/dev/zram9 none swap defaults 0 0".into(),
            format!("{here}/drive/below /data none bind 0 0"),
        ] {
            assert!(!names(&good, fstab), "{good}");
        }
        assert!(names(&format!("vault {here}/drive none luks"), crypttab));
        assert!(names("vault UUID=1 /dev/nosuch0n1 luks", crypttab));
        assert!(names(
            "vault UUID=1 none luks,header=/dev/nosuch0n1",
            crypttab
        ));
        assert!(!names("vault UUID=1 none luks # /dev/nosuch0n1", crypttab));
    }

    /// As these systems write them. No device in them exists where the tests run.
    #[test]
    fn the_settings_of_a_freshly_installed_server_name_no_drive() {
        let ubuntu_cloud = "\
LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,commit=30,errors=remount-ro\t0 1
LABEL=BOOT\t/boot\text4\tdefaults\t0 2
LABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1
";
        let ubuntu_installer = "\
# /etc/fstab: static file system information.
#
# Use 'blkid' to print the universally unique identifier for a
# device; this may be used with UUID= as a more robust way to name devices
# that works even if disks are added and removed. See fstab(5).
#
# <file system> <mount point>   <type>  <options>       <dump>  <pass>
# / was on /dev/ubuntu-vg/ubuntu-lv during curtin installation
/dev/disk/by-id/dm-uuid-LVM-0Xb1nosuch / ext4 defaults 0 1
# /boot was on /dev/nosuch0n1p2 during curtin installation
/dev/disk/by-uuid/5d0c1f3e-0000-4000-8000-000000000001 /boot ext4 defaults 0 1
# /boot/efi was on /dev/nosuch0n1p1 during curtin installation
/dev/disk/by-uuid/0000-0001 /boot/efi vfat defaults 0 1
/swap.img\tnone\tswap\tsw\t0\t0
";
        let hetzner_raid = "\
proc /proc proc defaults 0 0
# /dev/md/0
UUID=5d0c1f3e-0000-4000-8000-000000000002 none swap sw 0 0
# /dev/md/1
UUID=5d0c1f3e-0000-4000-8000-000000000003 /boot ext3 defaults 0 0
# /dev/md/2
UUID=5d0c1f3e-0000-4000-8000-000000000004 / ext4 defaults 0 0
";
        let hetzner_single = "\
proc /proc proc defaults 0 0
# efi-boot-partiton
UUID=0000-0002 /boot/efi vfat umask=0077 0 1
# /dev/nosuch0n1p2
UUID=5d0c1f3e-0000-4000-8000-000000000005 none swap sw 0 0
# /dev/nosuch0n1p3
UUID=5d0c1f3e-0000-4000-8000-000000000006 /boot ext3 defaults 0 0
/dev/md/2 / ext4 defaults 0 0 # was /dev/nosuch0n1p4
";
        for config in [ubuntu_cloud, ubuntu_installer, hetzner_raid, hetzner_single] {
            for entry in named(config, &NAMES[0]) {
                assert!(
                    !could_be(&entry, Path::new("/dev/spare"), 0).unwrap(),
                    "{entry:?}"
                );
            }
        }
        let swaps = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/md0                                partition\t33520640\t0\t\t-2
/swap.img                               file\t\t8388604\t\t0\t\t-3
";
        assert_eq!(
            named(swaps, &NAMES[2]),
            [Path::new("/dev/md0"), Path::new("/swap.img")]
        );
    }

    #[test]
    fn a_partition_table_is_found_and_a_short_drive_is_an_error() {
        let disk = tempfile::tempfile().unwrap();
        let size = 1024 * 1024;
        let look = |logical| match sample(&disk, (size, logical, 4096)) {
            Ok(found) => Ok(found
                .iter()
                .any(|(_, bytes)| bytes.iter().any(|value| *value != 0))),
            Err(refused) => Err(refused.reason()),
        };
        assert_eq!(look(4096), Err("unreadable"));
        disk.set_len(size).unwrap();
        assert_eq!(look(4096), Ok(false));
        for (bytes, offset, logical) in [
            (&b"EFI PART"[..], size - 4096, 4096),
            (b"EFI PART", 4096, 4096),
            (b"EFI PART", 512, 512),
            (&[0x55, 0xaa], 510, 512),
        ] {
            disk.write_all_at(bytes, offset).unwrap();
            assert_eq!(look(logical), Err("device_unverified"), "{offset}");
            disk.write_all_at(&[0; 8], offset).unwrap();
        }
        disk.write_all_at(b"old data", size / 2).unwrap();
        assert_eq!(look(4096), Ok(true));
    }

    #[test]
    fn the_kernel_hardware_id_is_used_with_any_spaces_replaced() {
        let sysfs = tempfile::tempdir().unwrap();
        let path = sysfs.path();
        assert!(kernel_id(path).is_err());
        fs::create_dir(path.join("device")).unwrap();
        fs::write(path.join("device/wwid"), "t10.ATA     MODEL X   S123\n").unwrap();
        assert_eq!(kernel_id(path).unwrap(), "t10.ATA_MODEL_X_S123");
        fs::write(path.join("wwid"), "eui.0025385b21404321\n").unwrap();
        assert_eq!(kernel_id(path).unwrap(), "eui.0025385b21404321");
    }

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
}
