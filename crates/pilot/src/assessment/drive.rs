//! Which drives can hold sandboxes. The server check and the setup share these rules, so the
//! check never calls a drive suitable that setup refuses.

use super::read;
use serde::Deserialize;
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(crate) const COLUMNS: &str =
    "KNAME,TYPE,WWN,SERIAL,TRAN,SIZE,LOG-SEC,PHY-SEC,RO,RM,ROTA,MODEL,FSTYPE,MOUNTPOINTS,FSUSED";
const MIN_BYTES: u64 = 300 * 1024 * 1024;
const CONFIG_LIMIT: usize = 64 * 1024;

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
            (8..=128).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic())
        })
    }

    pub(crate) fn geometry(&self) -> Option<(u64, u64, u64)> {
        let (size, logical, physical) = (self.size?, self.logical?, self.physical?);
        (size >= MIN_BYTES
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

/// Whether nothing is built on this drive, and the drive is not built on something else.
pub(crate) fn stands_alone(sysfs: &Path) -> io::Result<bool> {
    Ok(sysfs.starts_with("/sys/devices")
        && (!sysfs.starts_with("/sys/devices/virtual") || has_one_controller(sysfs)?)
        && unused_hardware(sysfs)?)
}

/// Linux shows an NVMe drive that can have several controllers as a virtual disk above them.
/// With one PCIe controller it is an ordinary drive. With more there are several ways to it, and
/// something else could use the other one.
fn has_one_controller(sysfs: &Path) -> io::Result<bool> {
    let Some(subsystem) = sysfs.parent().filter(|path| {
        path.parent()
            .is_some_and(|parent| parent.ends_with("nvme-subsystem"))
    }) else {
        return Ok(false);
    };
    let mut controllers = Vec::new();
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
            controllers.push(entry.path());
        }
    }
    let [controller] = controllers.as_slice() else {
        return Ok(false);
    };
    Ok(fs::read_to_string(controller.join("transport"))?.trim() == "pcie")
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
    for file in ["/etc/fstab", "/etc/crypttab", "/proc/swaps"] {
        let config = match read(file, CONFIG_LIMIT) {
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
            assert!(!stands_alone(Path::new(elsewhere)).unwrap());
        }
    }

    #[test]
    fn an_nvme_drive_needs_exactly_one_pcie_controller() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let subsystem = root.join("nvme-subsystem/nvme-subsys0");
        let disk = subsystem.join("nvme0n1");
        fs::create_dir_all(&disk).unwrap();
        let attach = |name: &str, transport: &str| {
            let controller = root.join("pci0000:00").join(name);
            fs::create_dir_all(&controller).unwrap();
            fs::write(controller.join("transport"), format!("{transport}\n")).unwrap();
            std::os::unix::fs::symlink(&controller, subsystem.join(name)).unwrap();
            controller
        };
        assert!(!has_one_controller(&disk).unwrap());
        let first = attach("nvme0", "pcie");
        assert!(has_one_controller(&disk).unwrap());
        attach("nvme12", "pcie");
        assert!(!has_one_controller(&disk).unwrap());
        fs::remove_file(subsystem.join("nvme12")).unwrap();
        fs::write(first.join("transport"), "tcp\n").unwrap();
        assert!(!has_one_controller(&disk).unwrap());
        fs::remove_file(first.join("transport")).unwrap();
        assert!(has_one_controller(&disk).is_err());
        assert!(!has_one_controller(&root.join("block/dm-0")).unwrap());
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
