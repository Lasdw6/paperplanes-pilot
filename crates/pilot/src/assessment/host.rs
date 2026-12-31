use super::errors::{LocalIssue, ReadArea};
use super::hardware_labels::HardwareLabels;
use super::{Errors, GIB, MIB, aliases, read, tool};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::{IpAddr, Ipv4Addr},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        io::AsRawFd,
    },
    path::Path,
};

pub(super) async fn system(
    labels: &HardwareLabels,
    key: Option<&[u8]>,
    errors: &mut Errors,
) -> Value {
    let release = errors
        .read(ReadArea::System, read("/etc/os-release", 16 * 1024))
        .unwrap_or_default();
    let os = os_release(&release);
    let virtualized = match tool("/usr/bin/systemd-detect-virt", &[]).await {
        Ok((false, bytes)) if bytes == b"none\n" => "none",
        Ok((true, _)) => match tool("/usr/bin/systemd-detect-virt", &["--container"]).await {
            Ok((true, _)) => "container",
            Ok((false, bytes)) if bytes == b"none\n" => "vm",
            _ => "unknown",
        },
        _ => "unknown",
    };
    if virtualized == "unknown" {
        errors.add(LocalIssue::VirtualizationUnknown);
    }
    json!({
        "hostname": aliases::host(key),
        "os_id": errors.fact(ReadArea::System, os.get("ID")).and_then(|id| os_id(id, labels)),
        "os_version": errors.fact(ReadArea::System, os.get("VERSION_ID")).and_then(|raw| labels.visible(raw)),
        "kernel": errors.read(ReadArea::System, labels.read_kernel("/proc/sys/kernel/osrelease")).flatten(),
        "arch": std::env::consts::ARCH,
        "systemd": errors.read(ReadArea::System, read("/proc/1/comm", 256)).map(|data| data == "systemd\n"),
        "cgroup_v2": cgroup_v2(errors),
        "virtualized": virtualized,
        "vendor": dmi("sys_vendor", labels, errors),
        "product": dmi("product_name", labels, errors),
    })
}

fn os_release(contents: &str) -> BTreeMap<&str, &str> {
    contents
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            let value = value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or(value);
            matches!(key, "ID" | "VERSION_ID").then_some((key, value))
        })
        .collect()
}

/// A public distribution ID stays visible even when the hostname is the same word,
/// such as the default hostname `ubuntu`. Hiding it would hide a supported system.
fn os_id<'a>(id: &'a str, labels: &HardwareLabels) -> Option<&'a str> {
    const PUBLIC: &[&str] = &[
        "almalinux",
        "alpine",
        "amzn",
        "arch",
        "centos",
        "debian",
        "fedora",
        "linuxmint",
        "opensuse-leap",
        "rhel",
        "rocky",
        "sles",
        "ubuntu",
    ];
    if PUBLIC.contains(&id) {
        Some(id)
    } else {
        labels.visible(id)
    }
}

fn approved<'a>(input: &str, values: &[&'a str], fallback: &'a str) -> &'a str {
    values
        .iter()
        .copied()
        .find(|value| *value == input)
        .unwrap_or(fallback)
}

fn dmi(name: &str, labels: &HardwareLabels, errors: &mut Errors) -> Option<String> {
    match labels.read_visible(Path::new("/sys/class/dmi/id").join(name)) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !cfg!(target_arch = "x86_64") => {
            None
        }
        Err(error) => {
            errors.add(ReadArea::System.io_issue(&error));
            None
        }
    }
}

fn cgroup_v2(errors: &mut Errors) -> Option<bool> {
    let controllers = match read("/sys/fs/cgroup/cgroup.controllers", 4096) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(false),
        Err(error) => return errors.read(ReadArea::System, Err(error)),
    };
    let nodes = read("/sys/devices/system/node/online", 4096)
        .ok()
        .and_then(|raw| cpu_list(&raw));
    errors.fact(ReadArea::System, required_controllers(&controllers, nodes))
}

fn required_controllers(controllers: &str, nodes: Option<usize>) -> Option<bool> {
    let has = |name| {
        controllers
            .split_ascii_whitespace()
            .any(|value| value == name)
    };
    if !["cpu", "memory", "io"].into_iter().all(has) {
        return Some(false);
    }
    if has("cpuset") {
        return Some(true);
    }
    nodes.map(|count| count <= 1)
}

pub(super) fn cpu(labels: &HardwareLabels, errors: &mut Errors) -> Value {
    let raw = errors
        .read(ReadArea::Cpu, read("/proc/cpuinfo", 8 * MIB as usize))
        .unwrap_or_default();
    let cpu = cpuinfo(&raw);
    let sockets = (!cpu.cores.is_empty()).then(|| {
        cpu.cores
            .iter()
            .map(|(socket, _)| socket)
            .collect::<BTreeSet<_>>()
            .len()
    });
    let physical = (!cpu.cores.is_empty()).then_some(cpu.cores.len());
    let logical = (cpu.logical > 0).then_some(cpu.logical);
    let numa = errors
        .read(ReadArea::Cpu, read("/sys/devices/system/node/online", 4096))
        .and_then(|raw| cpu_list(&raw));
    let (device, kvm) = kvm_test();
    if matches!(kvm, None | Some("denied")) {
        errors.add(if kvm == Some("denied") {
            LocalIssue::KvmPermissionDenied
        } else {
            LocalIssue::KvmProbeUnavailable
        });
    }
    json!({
        "model":errors.fact(ReadArea::Cpu, cpu.model).and_then(|value| labels.visible(value)),
        "vendor":errors.fact(ReadArea::Cpu, cpu.vendor).and_then(|value| labels.visible(value)),
        "sockets":errors.fact(ReadArea::Cpu, sockets), "physical_cores":errors.fact(ReadArea::Cpu, physical),
        "logical_cpus":errors.fact(ReadArea::Cpu, logical),
        "smt":errors.fact(ReadArea::Cpu, physical.zip(logical).map(|(physical, logical)| logical > physical)),
        "numa_nodes":errors.fact(ReadArea::Cpu, numa),
        "virtualization":errors.fact(ReadArea::Cpu, cpu.virtualization),
        "kvm_device":device, "kvm_create_vm":kvm,
    })
}

#[derive(Default)]
struct CpuInfo<'a> {
    model: Option<&'a str>,
    vendor: Option<&'a str>,
    cores: BTreeSet<(u32, u32)>,
    logical: usize,
    virtualization: Option<&'static str>,
}

fn cpuinfo(raw: &str) -> CpuInfo<'_> {
    let mut info = CpuInfo::default();
    let mut flags_seen = 0;
    let mut vmx = 0;
    let mut svm = 0;
    let mut complete_topology = true;
    for record in raw.split("\n\n") {
        let fields: BTreeMap<_, _> = record
            .lines()
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(key, value)| (key.trim(), value.trim()))
            })
            .collect();
        let Some(_logical) = fields
            .get("processor")
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        info.logical += 1;
        info.model = info.model.or_else(|| fields.get("model name").copied());
        info.vendor = info.vendor.or_else(|| fields.get("vendor_id").copied());
        let socket = fields.get("physical id").and_then(|v| v.parse().ok());
        let core = fields.get("core id").and_then(|v| v.parse().ok());
        if let Some(pair) = socket.zip(core) {
            info.cores.insert(pair);
        } else {
            complete_topology = false;
        }
        if let Some(flags) = fields.get("flags") {
            flags_seen += 1;
            vmx += usize::from(flags.split_ascii_whitespace().any(|f| f == "vmx"));
            svm += usize::from(flags.split_ascii_whitespace().any(|f| f == "svm"));
        }
    }
    if !complete_topology {
        info.cores.clear();
    }
    info.virtualization = if flags_seen == 0 || flags_seen != info.logical {
        None
    } else if vmx == flags_seen {
        Some("vmx")
    } else if svm == flags_seen {
        Some("svm")
    } else if svm == 0 && vmx == 0 {
        Some("none")
    } else {
        None
    };
    info
}

fn cpu_list(raw: &str) -> Option<usize> {
    Some(
        cpu_ranges(raw)?
            .iter()
            .map(|(start, end)| (end - start + 1) as usize)
            .sum(),
    )
}

fn cpu_ranges(raw: &str) -> Option<Vec<(u32, u32)>> {
    let mut highest = None;
    let mut ranges = Vec::new();
    for part in raw.trim().split(',') {
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let (start, end): (u32, u32) = (start.parse().ok()?, end.parse().ok()?);
        if start > end || highest.is_some_and(|previous| start <= previous) || end >= 65536 {
            return None;
        }
        highest = Some(end);
        ranges.push((start, end));
    }
    (!ranges.is_empty()).then_some(ranges)
}

pub(super) fn numa_topology() -> Option<Vec<(u64, u64)>> {
    let root = Path::new("/sys/devices/system/node");
    let online = read(root.join("online"), 4096).ok()?;
    let ids: Vec<_> = cpu_ranges(&online)?
        .into_iter()
        .flat_map(|(start, end)| start..=end)
        .take(513)
        .collect();
    if ids.len() > 512 {
        return None;
    }
    let mut topology = Vec::new();
    for id in ids {
        let path = root.join(format!("node{id}"));
        let cpu_text = read(path.join("cpulist"), 4096).ok()?;
        let cpus = if cpu_text.trim().is_empty() {
            0
        } else {
            cpu_list(&cpu_text)?
        };
        let meminfo = read(path.join("meminfo"), 32768).ok()?;
        let prefix = format!("Node {id} ");
        let mem = meminfo
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect::<Vec<_>>()
            .join("\n");
        let total = *meminfo_fields(&mem).get("MemTotal")?;
        let memory = usable_memory(total, node_hugepages(&path)?);
        if cpus > 0 && memory > 0 {
            topology.push((cpus as u64, memory));
        }
    }
    (!topology.is_empty()).then_some(topology)
}

fn node_hugepages(node: &Path) -> Option<u64> {
    let entries = match fs::read_dir(node.join("hugepages")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(0),
        Err(_) => return None,
    };
    let mut kib = 0_u64;
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let size: u64 = name
            .to_str()?
            .strip_prefix("hugepages-")?
            .strip_suffix("kB")?
            .parse()
            .ok()?;
        for counter in ["nr_hugepages", "surplus_hugepages"] {
            let pages: u64 = read(entry.path().join(counter), 128)
                .ok()?
                .trim()
                .parse()
                .ok()?;
            kib = kib.checked_add(size.checked_mul(pages)?)?;
        }
    }
    Some(kib.div_ceil(1024))
}

fn usable_memory(total: u64, reserved: u64) -> u64 {
    total.saturating_sub(reserved)
}

fn kvm_test() -> (Option<bool>, Option<&'static str>) {
    let path = "/dev/kvm";
    match fs::metadata(path) {
        Ok(metadata) if !metadata.file_type().is_char_device() => {
            return (Some(false), Some("missing"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return (Some(false), Some("missing"));
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return (None, Some("denied"));
        }
        Err(_) => return (None, None),
    }
    let device = match fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(device) => device,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return (Some(true), Some("denied"));
        }
        Err(_) => return (Some(true), Some("failed")),
    };
    // These Linux KVM requests take integer arguments, with no user pointers.
    // The successful CREATE_VM request returns an empty VM descriptor. Close it
    // immediately. No guest memory, vCPU or disk is created.
    unsafe {
        if libc::ioctl(device.as_raw_fd(), 0xAE00, 0) != 12 {
            return (Some(true), Some("failed"));
        }
        let descriptor = libc::ioctl(device.as_raw_fd(), 0xAE01, 0);
        if descriptor >= 0 {
            libc::close(descriptor);
            (Some(true), Some("ok"))
        } else if io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied {
            (Some(true), Some("denied"))
        } else {
            (Some(true), Some("failed"))
        }
    }
}

pub(super) fn memory(errors: &mut Errors) -> Value {
    let raw = errors
        .read(ReadArea::Memory, read("/proc/meminfo", 32 * 1024))
        .unwrap_or_default();
    let fields = meminfo_fields(&raw);
    json!({
        "total_mib": errors.fact(ReadArea::Memory, fields.get("MemTotal")),
        "available_mib": errors.fact(ReadArea::Memory, fields.get("MemAvailable")),
        "usable_mib": errors.fact(ReadArea::Memory, fields.get("MemTotal").zip(fields.get("Hugetlb")).map(|(total, reserved)| usable_memory(*total, *reserved))),
        "swap_mib": errors.fact(ReadArea::Memory, fields.get("SwapTotal")),
        "hugepages_reserved_mib": errors.fact(ReadArea::Memory, fields.get("Hugetlb")),
    })
}

fn meminfo_fields(raw: &str) -> BTreeMap<&str, u64> {
    raw.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            let mut value = value.split_ascii_whitespace();
            let kib = value.next()?.parse::<u64>().ok()?;
            (value.next() == Some("kB") && value.next().is_none()).then_some((key, kib / 1024))
        })
        .collect()
}

const BLOCK_COLUMNS: &str = "KNAME,TYPE,SIZE,ROTA,TRAN,MODEL,SERIAL,FSTYPE,MOUNTPOINTS,FSUSED,RO";
#[derive(Deserialize)]
struct BlockList {
    blockdevices: Vec<Block>,
}

#[derive(Deserialize)]
struct Block {
    kname: String,
    #[serde(rename = "type")]
    kind: String,
    size: Option<u64>,
    rota: Option<bool>,
    tran: Option<String>,
    model: Option<String>,
    serial: Option<String>,
    fstype: Option<String>,
    mountpoints: Option<Vec<Option<String>>>,
    fsused: Option<u64>,
    ro: Option<bool>,
    #[serde(default)]
    children: Vec<Block>,
}

pub(super) async fn disks(
    labels: &mut HardwareLabels,
    key: Option<&[u8]>,
    errors: &mut Errors,
) -> (Vec<Value>, Option<u64>) {
    let result = tool(
        "/usr/bin/lsblk",
        &[
            "--json",
            "--bytes",
            "--tree=KNAME",
            "--output",
            BLOCK_COLUMNS,
        ],
    )
    .await;
    let Some((true, bytes)) = errors.read(ReadArea::Disk, result) else {
        errors.add(LocalIssue::BlockInventoryUnavailable);
        return (Vec::new(), None);
    };
    let Ok(list) = serde_json::from_slice::<BlockList>(&bytes) else {
        errors.add(LocalIssue::InvalidBlockInventory);
        return (Vec::new(), None);
    };
    for block in &list.blockdevices {
        if let Some(serial) = &block.serial {
            labels.remember(serial);
        }
    }
    let swaps = errors.read(ReadArea::Disk, active_swaps());
    let mut report = Vec::new();
    let mut best = None;
    for block in list.blockdevices.iter().filter(|block| {
        matches!(
            block.kind.as_str(),
            "disk" | "md" | "mpath" | "lvm" | "crypt"
        ) || block.kind.starts_with("raid")
    }) {
        if report.len() == 128 {
            errors.add(LocalIssue::DiskInventoryTruncated);
            break;
        }
        if !device_name(&block.kname) {
            errors.add(LocalIssue::InvalidDeviceName);
            continue;
        }
        let disk_id = device_label(key, &block.kname);
        let mut partitions = Vec::new();
        let mut is_system = system_mount(block);
        let disk_layers = layers(block);
        let mut used = block.fstype.is_some() || mounted(block) || block.kind != "disk";
        let mut raid_member =
            block.fstype.as_deref() == Some("linux_raid_member") || disk_layers.contains("raid");
        let mut has_lvm =
            block.fstype.as_deref() == Some("LVM2_member") || disk_layers.contains("lvm");
        let mut has_crypt =
            block.fstype.as_deref() == Some("crypto_LUKS") || disk_layers.contains("crypt");
        let mut fit = "no";
        let mut available = 0;
        let active_swap = tree_has_active_swap(block, swaps.as_ref());
        let clean_parent =
            direct_parent(block, swaps.as_ref(), Path::new("/sys/class/block"), errors);
        for (index, part) in block
            .children
            .iter()
            .filter(|child| child.kind == "part")
            .enumerate()
        {
            if index == 128 {
                errors.add(LocalIssue::DiskInventoryTruncated);
                used = true;
                break;
            }
            if !device_name(&part.kname) {
                errors.add(LocalIssue::InvalidDeviceName);
                used = true;
                continue;
            }
            let part_layers = layers(part);
            let fs = part.fstype.as_deref();
            let part_swap = is_active_swap(part, swaps.as_ref());
            is_system |= system_mount(part);
            used |= fs.is_some() || mounted(part) || !part.children.is_empty();
            raid_member |= fs == Some("linux_raid_member") || part_layers.contains("raid");
            has_lvm |= fs == Some("LVM2_member") || part_layers.contains("lvm");
            has_crypt |= fs == Some("crypto_LUKS") || part_layers.contains("crypt");
            if clean_parent
                && part_layers.is_empty()
                && free_device(part, part_swap, errors).await
                && let Some(size) = part.size
            {
                fit = "partition";
                available = available.max(size / MIB);
            }
            let filesystem = fs.map_or("none", |fs| {
                approved(
                    fs,
                    &[
                        "btrfs",
                        "crypto_LUKS",
                        "exfat",
                        "ext2",
                        "ext3",
                        "ext4",
                        "f2fs",
                        "linux_raid_member",
                        "LVM2_member",
                        "ntfs",
                        "swap",
                        "vfat",
                        "xfs",
                        "zfs_member",
                    ],
                    "other",
                )
            });
            let used_gib = if mounted(part) && !part_swap {
                errors.fact(ReadArea::Disk, part.fsused.map(to_gib))
            } else {
                None
            };
            partitions.push(json!({
                "id":device_label(key, &part.kname),
                "size_gib":errors.fact(ReadArea::Disk, part.size.map(to_gib)),
                "filesystem":filesystem,
                "mounted_at_kind":mount_kind(part),
                "used_gib":used_gib,
                "layers":part_layers,
            }));
        }
        if clean_parent
            && free_device(block, active_swap, errors).await
            && let Some(size) = block.size
        {
            fit = "whole_disk";
            available = size / MIB;
        }
        if available != 0 {
            best = Some(best.unwrap_or(0).max(available));
        }
        let mut roles = Vec::new();
        if is_system {
            roles.push("system");
        }
        if used && !is_system {
            roles.push("data");
        }
        if raid_member {
            roles.push("raid_member");
        }
        if has_lvm {
            roles.push("lvm");
        }
        if has_crypt {
            roles.push("encrypted");
        }
        if roles.is_empty() {
            roles.push(if fit == "no" { "unknown" } else { "unused" });
        }
        let reason = match fit {
            "whole_disk" => "blank_direct_device",
            "partition" => "blank_direct_partition",
            _ if active_swap => "active_swap",
            _ if is_system => "system_disk",
            _ if raid_member || has_lvm || has_crypt => "stacked_device",
            _ if used => "existing_data",
            _ if block.ro == Some(true) => "read_only",
            _ => "device_unverified",
        };
        report.push(json!({
            "id": disk_id, "model": block.model.as_deref().and_then(|model| labels.visible(model)),
            "size_gib":errors.fact(ReadArea::Disk, block.size.map(to_gib)),
            "rotational":errors.fact(ReadArea::Disk, block.rota),
            "transport":block.tran.as_deref().map_or("none", |transport| approved(transport, &[
                "ata", "fc", "iscsi", "nvme", "sas", "sata", "scsi", "usb", "virtio",
            ], "other")),
            "role":roles, "partitions":partitions, "fit":fit, "reason":reason,
        }));
    }
    (report, best)
}

fn to_gib(bytes: u64) -> f64 {
    (bytes / MIB) as f64 / (GIB / MIB) as f64
}

fn device_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

pub(crate) fn device_label(key: Option<&[u8]>, name: &str) -> String {
    let path = fs::canonicalize(Path::new("/sys/class/block").join(name)).ok();
    let path = path.as_ref().and_then(|path| path.to_str()).unwrap_or(name);
    aliases::disk(key, path)
}

fn layers(block: &Block) -> BTreeSet<&'static str> {
    let mut result = BTreeSet::new();
    match block.kind.as_str() {
        "crypt" => {
            result.insert("crypt");
        }
        "lvm" => {
            result.insert("lvm");
        }
        "md" => {
            result.insert("raid");
        }
        name if name.starts_with("raid") => {
            result.insert("raid");
        }
        _ => {}
    }
    for child in &block.children {
        result.extend(layers(child));
    }
    result
}

fn mount_kind(block: &Block) -> &'static str {
    let mut result = "none";
    for path in block.mountpoints.iter().flatten().flatten() {
        match path.as_str() {
            "/" => return "root",
            "/boot" | "/boot/efi" => result = "boot",
            _ if result == "none" => result = "data",
            _ => {}
        }
    }
    result
}

fn mounted(block: &Block) -> bool {
    mount_kind(block) != "none"
}

fn system_mount(block: &Block) -> bool {
    matches!(mount_kind(block), "root" | "boot") || block.children.iter().any(system_mount)
}

// Inspect the physical disk itself and the candidate partition. A sibling
// partition can hold RAID or LVM without making this partition stacked.
fn direct_parent(
    block: &Block,
    swaps: Option<&BTreeSet<u64>>,
    sysfs_root: &Path,
    errors: &mut Errors,
) -> bool {
    if block.kind != "disk"
        || block.ro != Some(false)
        || block.fstype.is_some()
        || mounted(block)
        || block.mountpoints.is_none()
        || swaps.is_none()
        || tree_has_active_swap(block, swaps)
    {
        return false;
    }
    let sysfs = sysfs_root.join(&block.kname);
    errors
        .read(
            ReadArea::Disk,
            sysfs.canonicalize().and_then(|path| direct_disk(&path)),
        )
        .unwrap_or(false)
}

fn direct_disk(path: &Path) -> io::Result<bool> {
    Ok(allowed_disk_path(path)
        && directory_empty(&path.join("slaves"))?
        && !path.join("dm").try_exists()?
        && !path.join("loop").try_exists()?
        && directory_empty(&path.join("holders"))?)
}

fn allowed_disk_path(path: &Path) -> bool {
    let virtual_root = Path::new("/sys/devices/virtual");
    !path.starts_with(virtual_root) || path.starts_with(virtual_root.join("nvme-subsystem"))
}

fn directory_empty(path: &Path) -> io::Result<bool> {
    Ok(fs::read_dir(path)?.next().transpose()?.is_none())
}

fn active_swaps() -> io::Result<BTreeSet<u64>> {
    let raw = read("/proc/swaps", 64 * 1024)?;
    let mut devices = BTreeSet::new();
    for line in raw.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace();
        let path = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        if fields.next() == Some("partition") {
            match fs::metadata(path) {
                Ok(device) => {
                    devices.insert(device.rdev());
                }
                // A device hidden by the current mount namespace is also
                // visible as [SWAP] to lsblk when it has a block node here.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(devices)
}

fn is_active_swap(block: &Block, devices: Option<&BTreeSet<u64>>) -> bool {
    block
        .mountpoints
        .iter()
        .flatten()
        .flatten()
        .any(|mount| mount == "[SWAP]")
        || devices.is_some_and(|devices| {
            !devices.is_empty()
                && fs::metadata(Path::new("/dev").join(&block.kname))
                    .is_ok_and(|file| devices.contains(&file.rdev()))
        })
}

fn tree_has_active_swap(block: &Block, devices: Option<&BTreeSet<u64>>) -> bool {
    is_active_swap(block, devices)
        || block
            .children
            .iter()
            .any(|child| tree_has_active_swap(child, devices))
}

async fn free_device(block: &Block, active_swap: bool, errors: &mut Errors) -> bool {
    let path = format!("/dev/{}", block.kname);
    candidate_device(
        block,
        active_swap,
        errors,
        Path::new("/sys/class/block"),
        tool(
            "/usr/sbin/wipefs",
            &["--no-act", "--noheadings", "--output", "TYPE", "--", &path],
        ),
    )
    .await
}

async fn candidate_device(
    block: &Block,
    active_swap: bool,
    errors: &mut Errors,
    sysfs_root: &Path,
    signatures: impl Future<Output = io::Result<(bool, Vec<u8>)>>,
) -> bool {
    if active_swap
        || !block.children.is_empty()
        || block.fstype.is_some()
        || mounted(block)
        || block.mountpoints.is_none()
        || block.ro != Some(false)
        || block.size.is_none_or(|size| size < 300 * MIB)
    {
        return false;
    }

    let sysfs = sysfs_root.join(&block.kname);
    let Some(path) = errors.read(ReadArea::Disk, sysfs.canonicalize()) else {
        return false;
    };
    if errors.read(ReadArea::Disk, directory_empty(&path.join("holders"))) != Some(true) {
        return false;
    }

    // wipefs with no erase option lists only recognized on-disk signatures.
    // A missing signature is evidence of a candidate, not proof it has no data.
    match signatures.await {
        Ok((true, bytes)) => signatures_absent(&bytes),
        Ok((false, _)) => {
            errors.add(LocalIssue::SignatureProbeFailed);
            false
        }
        Err(error) => {
            errors.add(ReadArea::Disk.io_issue(&error));
            false
        }
    }
}

fn signatures_absent(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_whitespace)
}

pub(super) async fn network(errors: &mut Errors) -> Value {
    let (addresses, ipv4, ipv6, nft) = tokio::join!(
        tool("/usr/sbin/ip", &["-json", "address", "show"]),
        tool(
            "/usr/sbin/ip",
            &["-json", "-4", "route", "show", "table", "all"]
        ),
        tool(
            "/usr/sbin/ip",
            &["-json", "-6", "route", "show", "table", "all"]
        ),
        nft_tables(),
    );
    let addresses = command_json(addresses, errors).unwrap_or_default();
    let (interfaces, addresses_known, address_conflict) = network_interfaces(&addresses, errors);

    let routes4 = command_json(ipv4, errors).and_then(|routes| route_info(&routes));
    let routes6 = command_json(ipv6, errors);
    let conflict = if address_conflict || routes4.is_some_and(|(_, conflict)| conflict) {
        Some(true)
    } else {
        (addresses_known && routes4.is_some()).then_some(false)
    };
    let default = match (routes4, routes6) {
        (Some((true, _)), _) => Some(true),
        (_, Some(ref routes)) if routes.iter().any(default_route) => Some(true),
        (Some(_), Some(_)) => Some(false),
        _ => None,
    };

    json!({
        "interfaces":interfaces,
        "default_route":errors.fact(ReadArea::Network,default),
        "ip_forward":errors.fact(ReadArea::Network,read("/proc/sys/net/ipv4/ip_forward",32).ok().and_then(|value| match value.trim() {"0"=>Some(false),"1"=>Some(true),_=>None})),
        "firewall":firewall(nft, errors),
        "transit_range_conflict":errors.fact(ReadArea::Network,conflict),
        "dns_ok":null,"outbound":[],
        "clock_synced":clock_synced().or_else(|| { errors.add(LocalIssue::ClockStatusUnavailable); None }),
    })
}

fn network_interfaces(addresses: &[Value], errors: &mut Errors) -> (Vec<Value>, bool, bool) {
    let mut interfaces = Vec::new();
    let mut address_conflict = false;
    let mut addresses_known = !addresses.is_empty();
    for interface in addresses.iter().filter(|i| i["ifname"] != "lo") {
        if interfaces.len() == 128 {
            errors.add(LocalIssue::NetworkInventoryTruncated);
            addresses_known = false;
            break;
        }
        let Some(name) = interface["ifname"]
            .as_str()
            .filter(|name| interface_name(name))
        else {
            errors.add(LocalIssue::InvalidInterfaceName);
            addresses_known = false;
            continue;
        };
        let Some(display_name) = interface_label(interface) else {
            errors.add(LocalIssue::InvalidInterfaceIndex);
            addresses_known = false;
            continue;
        };
        let state = interface["operstate"]
            .as_str()
            .and_then(|state| match state {
                "UP" => Some("up"),
                "DOWN" => Some("down"),
                "DORMANT" => Some("dormant"),
                "LOWERLAYERDOWN" => Some("lowerlayerdown"),
                "NOTPRESENT" => Some("notpresent"),
                "TESTING" => Some("testing"),
                "UNKNOWN" => Some("unknown"),
                _ => None,
            });
        let speed = if state == Some("up") {
            link_speed(
                read(Path::new("/sys/class/net").join(name).join("speed"), 128),
                errors,
            )
        } else {
            None
        };
        let mut kinds = BTreeSet::new();
        if let Some(values) = interface["addr_info"].as_array() {
            for value in values {
                match value["local"]
                    .as_str()
                    .and_then(|address| address.parse::<IpAddr>().ok())
                {
                    Some(IpAddr::V4(address)) => {
                        let Some(prefix) =
                            value["prefixlen"].as_u64().filter(|length| *length <= 32)
                        else {
                            addresses_known = false;
                            continue;
                        };
                        address_conflict |= overlaps_transit(address, prefix as u8);
                        kinds.insert(
                            if address.is_private()
                                || address.is_loopback()
                                || address.is_link_local()
                            {
                                "private_v4"
                            } else {
                                "public_v4"
                            },
                        );
                    }
                    Some(IpAddr::V6(_)) => {
                        kinds.insert("v6");
                    }
                    None => addresses_known = false,
                }
            }
        } else {
            addresses_known = false;
        }
        if state.is_none() {
            errors.add(LocalIssue::LinkStateUnavailable);
        }
        interfaces.push(
            json!({"name":display_name,"speed_mbps":speed,"state":state,"address_kinds":kinds}),
        );
    }

    (interfaces, addresses_known, address_conflict)
}

fn link_speed(result: io::Result<String>, errors: &mut Errors) -> Option<u32> {
    match result {
        Ok(raw) => match raw.trim() {
            "-1" | "4294967295" | "0" => None,
            speed => errors.fact(ReadArea::Network, speed.parse().ok()),
        },
        Err(error)
            if matches!(
                rustix::io::Errno::from_io_error(&error),
                Some(
                    rustix::io::Errno::INVAL
                        | rustix::io::Errno::OPNOTSUPP
                        | rustix::io::Errno::NOENT
                )
            ) =>
        {
            // Virtual interfaces and drivers without link settings can omit
            // the file, return EINVAL/EOPNOTSUPP, or report SPEED_UNKNOWN.
            None
        }
        Err(error) => {
            errors.add(ReadArea::Network.io_issue(&error));
            None
        }
    }
}

fn command_json(result: io::Result<(bool, Vec<u8>)>, errors: &mut Errors) -> Option<Vec<Value>> {
    match errors.read(ReadArea::Network, result)? {
        (true, bytes) => errors.fact(ReadArea::Network, serde_json::from_slice(&bytes).ok()),
        (false, _) => {
            errors.add(LocalIssue::NetworkProbeFailed);
            None
        }
    }
}

fn interface_label(interface: &Value) -> Option<String> {
    let index = interface["ifindex"].as_u64()?;
    (index > 0 && u32::try_from(index).is_ok()).then(|| format!("interface-{index}"))
}

fn interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn default_route(route: &Value) -> bool {
    route["dst"] == "default"
        && !matches!(
            route["type"].as_str(),
            Some("unreachable" | "blackhole" | "prohibit" | "throw")
        )
}

fn route_info(routes: &[Value]) -> Option<(bool, bool)> {
    let mut default = false;
    let mut conflict = false;
    for route in routes {
        let dst = route["dst"].as_str()?;
        if dst == "default" {
            default |= default_route(route);
        } else {
            let (address, prefix) = dst.split_once('/').unwrap_or((dst, "32"));
            let prefix: u8 = prefix.parse().ok()?;
            if prefix > 32 {
                return None;
            }
            conflict |= prefix != 0 && overlaps_transit(address.parse().ok()?, prefix);
        }
    }
    Some((default, conflict))
}

fn overlaps_transit(address: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(prefix.min(15)))
        .unwrap_or(0);
    (u32::from(address) & mask) == (u32::from(Ipv4Addr::new(198, 18, 0, 0)) & mask)
}

/// The tables of a firewall. Tables that let everything pass are left out, because tools leave
/// them behind when their last rule is deleted.
async fn nft_tables() -> io::Result<(bool, Vec<u8>)> {
    let nothing = Ok((true, Vec::new()));
    if !Path::new("/sys/module/nf_tables").exists() {
        return nothing;
    }
    let tables = tool("/usr/sbin/nft", &["list", "tables"]).await;
    if !matches!(&tables, Ok((true, found)) if !found.is_empty()) {
        return tables;
    }
    match tool("/usr/sbin/nft", &["--json", "list", "ruleset"]).await {
        Ok((true, rules)) if passes_everything(&rules) => nothing,
        _ => tables,
    }
}

/// No rule, and no chain that drops what it does not know. Anything unclear is a firewall.
fn passes_everything(rules: &[u8]) -> bool {
    serde_json::from_slice::<Value>(rules)
        .ok()
        .and_then(|rules| rules["nftables"].as_array().cloned())
        .is_some_and(|items| {
            !items.is_empty()
                && items.iter().all(|item| match item["chain"].as_object() {
                    Some(chain) => chain.get("policy").is_none_or(|policy| policy == "accept"),
                    None => ["metainfo", "table", "set", "map", "counter"]
                        .iter()
                        .any(|known| item.get(known).is_some()),
                })
        })
}

fn firewall(nft: io::Result<(bool, Vec<u8>)>, errors: &mut Errors) -> Option<&'static str> {
    let legacy = match read("/proc/net/ip_tables_names", 4096) {
        Ok(value) => Some(!value.trim().is_empty()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    let nftables = match nft {
        Ok((true, bytes)) => Some(!bytes.is_empty()),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && !Path::new("/sys/module/nf_tables").exists() =>
        {
            Some(false)
        }
        _ => None,
    };
    errors.fact(
        ReadArea::Network,
        match (legacy, nftables) {
            (Some(true), Some(true)) => Some("mixed"),
            (Some(true), Some(false)) => Some("iptables"),
            (Some(false), Some(true)) if Path::new("/run/firewalld.pid").exists() => {
                Some("firewalld")
            }
            (Some(false), Some(true)) => Some("nftables"),
            (Some(false), Some(false)) => Some("none"),
            _ => None,
        },
    )
}

pub(super) fn clock_synced() -> Option<bool> {
    // The kernel time status call has modes=0, so it cannot change time.
    unsafe {
        let mut status: libc::timex = std::mem::zeroed();
        let result = libc::adjtimex(&mut status);
        (result >= 0).then_some(result != libc::TIME_ERROR && status.status & libc::STA_UNSYNC == 0)
    }
    .or_else(|| {
        Path::new("/run/systemd/timesync/synchronized")
            .is_file()
            .then_some(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_controller_and_memory_evidence() {
        assert_eq!(required_controllers("cpu memory io", Some(1)), Some(true));
        assert_eq!(required_controllers("cpu memory io", Some(2)), Some(false));
        assert_eq!(required_controllers("cpu memory", Some(1)), Some(false));
        assert_eq!(
            required_controllers("cpu cpuset memory io", Some(2)),
            Some(true)
        );
        assert_eq!(required_controllers("cpu memory io", None), None);
        assert_eq!(usable_memory(16384, 8192), 8192);
        assert_eq!(usable_memory(10, 20), 0);
    }

    #[test]
    fn only_tables_that_pass_everything_are_no_firewall() {
        let rules = |items: Value| json!({"nftables": items}).to_string();
        let table = json!({"table": {"family": "ip", "name": "filter", "handle": 1}});
        let chain = |policy: &str| {
            json!({"chain": {"family": "ip", "table": "filter", "name": "OUTPUT", "handle": 1,
                "type": "filter", "hook": "output", "prio": 0, "policy": policy}})
        };
        let own =
            json!({"chain": {"family": "ip", "table": "filter", "name": "mine", "handle": 2}});
        let rule =
            json!({"rule": {"family": "ip", "table": "filter", "chain": "mine", "expr": []}});
        let version = json!({"metainfo": {"json_schema_version": 1}});
        for empty in [
            json!([version, table]),
            json!([version, table, chain("accept"), own]),
        ] {
            assert!(
                passes_everything(rules(empty.clone()).as_bytes()),
                "{empty}"
            );
        }
        for firewall in [
            json!([version, table, chain("drop")]),
            json!([version, table, chain("accept"), own, rule]),
            json!([version, table, {"flowtable": {}}]),
            json!([]),
        ] {
            assert!(
                !passes_everything(rules(firewall.clone()).as_bytes()),
                "{firewall}"
            );
        }
        assert!(!passes_everything(b"table ip filter"));
        assert!(!passes_everything(b""));
    }

    #[test]
    fn interface_label_does_not_encode_the_name() {
        let a = json!({"ifname":"enx001122334455","ifindex":3});
        let b = json!({"ifname":"wlx005566778899","ifindex":3});
        assert_eq!(interface_label(&a).as_deref(), Some("interface-3"));
        assert_eq!(interface_label(&a), interface_label(&b));
        assert!(interface_label(&json!({"ifname":"eth0","ifindex":0})).is_none());
    }

    #[test]
    fn unreported_speed_is_not_a_failed_read() {
        let mut errors = Errors::default();
        for errno in [
            rustix::io::Errno::INVAL,
            rustix::io::Errno::OPNOTSUPP,
            rustix::io::Errno::NOENT,
        ] {
            assert_eq!(link_speed(Err(errno.into()), &mut errors), None);
        }
        for raw in ["-1\n", "4294967295\n", "0\n"] {
            assert_eq!(link_speed(Ok(raw.into()), &mut errors), None);
        }
        assert_eq!(link_speed(Ok("10000\n".into()), &mut errors), Some(10000));
        assert!(errors.0.is_empty());
        assert_eq!(
            link_speed(Err(io::ErrorKind::PermissionDenied.into()), &mut errors),
            None
        );
        assert_eq!(link_speed(Ok("invalid\n".into()), &mut errors), None);
        assert_eq!(link_speed(Ok("4294967296\n".into()), &mut errors), None);
        assert!(errors.0.contains(&("network", "permission_denied")));
        assert!(errors.0.contains(&("network", "fact_unavailable")));
    }

    #[test]
    fn mac_named_interfaces_contribute_address_evidence_without_leaking_names() {
        let addresses = [
            json!({"ifname":"enxbe3af2b6059f","ifindex":3,"operstate":"DOWN",
                "addr_info":[{"local":"10.9.9.1","prefixlen":24}]}),
            json!({"ifname":"wlx005566778899","ifindex":4,"operstate":"DOWN",
                "addr_info":[{"local":"198.19.12.1","prefixlen":24}]}),
        ];
        let (interfaces, known, conflict) = network_interfaces(&addresses, &mut Errors::default());
        assert!(known);
        assert!(conflict);
        assert_eq!(
            interfaces,
            [
                json!({"name":"interface-3","speed_mbps":null,"state":"down","address_kinds":["private_v4"]}),
                json!({"name":"interface-4","speed_mbps":null,"state":"down","address_kinds":["public_v4"]}),
            ]
        );

        let (_, known, conflict) = network_interfaces(&addresses[..1], &mut Errors::default());
        assert!(known);
        assert!(!conflict);
    }

    #[tokio::test]
    async fn partition_candidate_checks_holders_and_signature_result() {
        let root = tempfile::tempdir().unwrap();
        let holders = root.path().join("sda4/holders");
        fs::create_dir_all(&holders).unwrap();
        let part: Block = serde_json::from_value(json!({
            "kname":"sda4","type":"part","ro":false,"size":1073741824,"mountpoints":[null],
        }))
        .unwrap();
        let candidate = |signatures: &'static [u8]| {
            let part = &part;
            let root = root.path();
            async move {
                candidate_device(
                    part,
                    false,
                    &mut Errors::default(),
                    root,
                    std::future::ready(Ok((true, signatures.to_vec()))),
                )
                .await
            }
        };
        assert!(candidate(b"\n").await);
        assert!(!candidate(b"LVM2_member\n").await);
        fs::write(holders.join("dm-0"), "").unwrap();
        assert!(!candidate(b"\n").await);
    }

    #[test]
    fn disk_holders_and_stacked_backing() {
        let temp = tempfile::tempdir().unwrap();
        for field in ["holders", "slaves"] {
            fs::create_dir(temp.path().join(field)).unwrap();
        }
        assert!(direct_disk(temp.path()).unwrap());
        let holder = temp.path().join("holders/dm-0");
        fs::write(&holder, "").unwrap();
        assert!(!direct_disk(temp.path()).unwrap());
        fs::remove_file(holder).unwrap();
        fs::write(temp.path().join("slaves/sda2"), "").unwrap();
        assert!(!direct_disk(temp.path()).unwrap());
        assert!(allowed_disk_path(Path::new(
            "/sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1"
        )));
        assert!(!allowed_disk_path(Path::new(
            "/sys/devices/virtual/block/dm-0"
        )));
    }

    #[test]
    fn signatures_and_active_swap_block_candidates() {
        assert!(signatures_absent(b"\n"));
        assert!(!signatures_absent(b"LVM2_member\n"));
        assert!(!signatures_absent(b"swap\n"));
        let active: Block =
            serde_json::from_value(json!({"kname":"sda2","type":"part","mountpoints":["[SWAP]"]}))
                .unwrap();
        assert!(is_active_swap(&active, None));
        assert_eq!(mount_kind(&active), "data");
        let list: BlockList = serde_json::from_value(json!({"blockdevices":[{"kname":"sda","type":"disk","children":[
            {"kname":"sda2","type":"part","fstype":"LVM2_member","children":[{"kname":"dm-0","type":"lvm"}]},
            {"kname":"sda4","type":"part","mountpoints":[null]}]}]})).unwrap();
        let mut block = list.blockdevices.into_iter().next().unwrap();
        block.ro = Some(false);
        block.mountpoints = Some(vec![None]);
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("sda/slaves")).unwrap();
        fs::create_dir_all(root.path().join("sda/holders")).unwrap();
        assert!(direct_parent(
            &block,
            Some(&BTreeSet::new()),
            root.path(),
            &mut Errors::default()
        ));
        assert!(!layers(&block.children[0]).is_empty());
        assert!(layers(&block.children[1]).is_empty());

        // A clean sibling becomes unsafe when active swap lives on a nested LV.
        block.children[0].children[0].mountpoints = Some(vec![Some("[SWAP]".into())]);
        assert!(tree_has_active_swap(&block, Some(&BTreeSet::new())));
        assert!(!direct_parent(
            &block,
            Some(&BTreeSet::new()),
            root.path(),
            &mut Errors::default()
        ));
    }

    #[test]
    fn a_hostname_equal_to_the_distribution_does_not_hide_it() {
        let mut labels = HardwareLabels::default();
        labels.remember("ubuntu\n");
        labels.remember("private-os");
        assert_eq!(os_id("ubuntu", &labels), Some("ubuntu"));
        assert_eq!(os_id("private-os", &labels), None);
        assert_eq!(os_id("nixos", &labels), Some("nixos"));
    }

    #[test]
    fn cpu_metadata_retains_the_complete_cpu_model_and_vendor() {
        let info = cpuinfo(
            "processor: 0\nmodel name: AMD EPYC 9654 96-Core Processor\nvendor_id: AuthenticAMD\n",
        );
        let labels = HardwareLabels::default();
        assert_eq!(
            labels.visible(info.model.unwrap()),
            Some("AMD EPYC 9654 96-Core Processor")
        );
        assert_eq!(labels.visible(info.vendor.unwrap()), Some("AuthenticAMD"));
    }

    #[test]
    fn proc_cpu_and_meminfo() {
        let info = cpuinfo(
            "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i9-14900K\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu vmx\n\nprocessor\t: 1\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu vmx\n",
        );
        assert_eq!(info.logical, 2);
        assert_eq!(info.cores.len(), 1);
        assert_eq!(info.virtualization, Some("vmx"));
        assert_eq!(
            cpuinfo("processor\t: 0\nflags\t\t: fpu vmx\n\nprocessor: 1\nflags: fpu\n")
                .virtualization,
            None
        );
        assert_eq!(cpuinfo("processor: xxx\n").logical, 0);
        let data = meminfo_fields(
            "MemTotal:       16345512 kB\nMemAvailable:   12756392 kB\nSwapTotal:       4194304 kB\nHugetlb:               0 kB\n",
        );
        assert_eq!(data["SwapTotal"], 4096);
        assert_eq!(data["Hugetlb"], 0);
        assert!(
            meminfo_fields("MemTotal: 999999999999999999999999 kB\nMemAvailable: 1 MB\n")
                .is_empty()
        );
        assert_eq!(cpu_list("0-3,8\n"), Some(5));
        assert_eq!(cpu_list("0-3,3-5"), None);
        assert_eq!(cpu_list("0-9999999999"), None);
    }

    #[test]
    fn device_and_route_metadata() {
        let blocks: BlockList = serde_json::from_str(r#"{"blockdevices":[{"kname":"sda","type":"disk","size":1099511627776,"rota":false,"tran":null,"model":"Virtual Disk","fstype":null,"mountpoints":[null],"fsused":null,"ro":false,"children":[{"kname":"sda1","type":"part","size":1073741824,"rota":false,"tran":null,"model":null,"fstype":"ext4","mountpoints":["/boot"],"fsused":281018368,"ro":false}]}]}"#).unwrap();
        assert!(system_mount(&blocks.blockdevices[0]));
        assert_eq!(mount_kind(&blocks.blockdevices[0].children[0]), "boot");
        assert!(!device_name("../../dev/mem"));
        assert!(interface_name("enp1s0.150"));
        assert!(!interface_name(".."));
        assert!(interface_name("192.0.2.1"));
        assert!(!interface_name(""));
        assert!(!interface_name("../enp1s0"));
        assert!(!interface_name("eth0\n"));
        let route = |input| serde_json::from_str::<Vec<Value>>(input).unwrap();
        assert_eq!(
            route_info(&route(
                r#"[{"dst":"default","dev":"eth0"},{"dst":"198.19.12.0/24","dev":"eth0"}]"#
            )),
            Some((true, true))
        );
        assert_eq!(
            route_info(&route(r#"[{"dst":"198.20.0.0/16","dev":"eth0"}]"#)),
            Some((false, false))
        );
        assert_eq!(route_info(&route(r#"[{"dst":"198.20.0.0/129"}]"#)), None);
        assert_eq!(
            os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\n").get("VERSION_ID"),
            Some(&"24.04")
        );
    }
}
