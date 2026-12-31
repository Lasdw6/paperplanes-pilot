use super::{
    CLAIM_RESULT_LIMIT, Enrollment, Error, Pending, REPORT_BYTES, Settings, invalid, json_bytes,
    read_json,
};
use pilot_link::{Renewal, TlsError};
use pilot_proto::Identity;
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};

const LOCK: &str = "/run/pilot-assess-install.lock";
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const STAGE: &str = "/var/lib/pilot-assess-install";
const CONFIG: &str = "/var/lib/pilot-assess";
const STATE: &str = "/var/lib/pilot-assess-state";
const BIN: &str = "/usr/local/bin/pilot";
pub(super) const SOCKET: &str = "/run/pilot-assess-trigger.sock";
const SERVICE: &str = "pilot-assess.service";
const SERVICE_DROP_INS: [&str; 2] = [
    "/etc/systemd/system/pilot-assess.service.d",
    "/run/systemd/system/pilot-assess.service.d",
];
const COLLECTOR_SOCKET: &str = "pilot-assess-collector.socket";
const COLLECTOR: &str = "pilot-assess-collector@.service";
const WORKER_SOCKET: &str = "pilot-datacenter-install.socket";
const WORKER_SERVICE: &str = "pilot-datacenter-install.service";
const WORKER_UNITS: [(&str, &str); 2] = [
    (
        WORKER_SOCKET,
        include_str!("../../../../install/pilot-datacenter-install.socket"),
    ),
    (
        WORKER_SERVICE,
        include_str!("../../../../install/pilot-datacenter-install.service"),
    ),
];
const WANTS: [(&str, &str); 2] = [
    ("multi-user.target.wants", SERVICE),
    ("sockets.target.wants", COLLECTOR_SOCKET),
];

const UNITS: [(&str, &str); 3] = [
    (
        SERVICE,
        include_str!("../../../../install/pilot-assess.service"),
    ),
    (
        COLLECTOR_SOCKET,
        include_str!("../../../../install/pilot-assess-collector.socket"),
    ),
    (
        COLLECTOR,
        include_str!("../../../../install/pilot-assess-collector@.service"),
    ),
];

pub(super) fn root() -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::Message("Run this command with sudo."));
    }
    Ok(())
}

pub(super) struct InstallLock {
    file: File,
}

thread_local! {
    static HELD: Cell<bool> = const { Cell::new(false) };
}

/// Run async work from a blocking thread. The install worker takes the install lock on its few
/// async threads too, so waiting here with the lock held can stop all of them for good. Save
/// first, drop the lock, wait, and then read the record again under a new lock.
pub(super) fn wait<T>(work: impl Future<Output = T>) -> T {
    assert!(!HELD.get(), "waiting with the install lock held");
    tokio::runtime::Handle::current().block_on(work)
}

impl Drop for InstallLock {
    fn drop(&mut self) {
        HELD.set(false);
        if lock_is_current(&self.file).unwrap_or(false) {
            let _ = fs::remove_file(LOCK);
        }
    }
}

fn lock_is_current(file: &File) -> io::Result<bool> {
    let opened = file.metadata()?;
    Ok(fs::symlink_metadata(LOCK)
        .is_ok_and(|current| opened.dev() == current.dev() && opened.ino() == current.ino()))
}

pub(super) fn lock() -> io::Result<InstallLock> {
    loop {
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(LOCK)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() > 1
        {
            return Err(io::Error::other(
                "The Pilot installation lock has unexpected ownership or permissions.",
            ));
        }
        fs2::FileExt::lock_exclusive(&file)?;
        // A waiter may still hold the inode of the lock a previous process
        // removed. It must acquire the current entry before changing anything.
        if lock_is_current(&file)? {
            HELD.set(true);
            return Ok(InstallLock { file });
        }
    }
}

pub(super) fn config_path(name: &str) -> PathBuf {
    Path::new(CONFIG).join(name)
}

pub(super) fn state_path(name: &str) -> PathBuf {
    Path::new(STATE).join(name)
}

fn state_record() -> PathBuf {
    Path::new(STAGE).join("state.json")
}

pub(super) fn load_pending() -> io::Result<Option<Pending>> {
    if !safe_dir(Path::new(STAGE), 0, 0, 0o700)? {
        return Ok(None);
    }
    match read_json(state_record(), 2 * REPORT_BYTES + 3 * CLAIM_RESULT_LIMIT) {
        Ok(pending) => Ok(Some(pending)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn save_pending(pending: &Pending) -> io::Result<()> {
    directory(Path::new(STAGE), 0, 0, 0o700)?;
    let bytes = json_bytes(pending)?;
    let path = Path::new(STAGE).join(".state.new");
    remove_file(&path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&path, state_record())?;
    File::open(STAGE)?.sync_all()?;
    Ok(())
}

pub(super) fn discard_pending() -> io::Result<()> {
    clear_install_files()?;
    remove_file(&Path::new(STAGE).join("managed-install.json"))?;
    remove_file(&state_record())?;
    remove_file(&Path::new(STAGE).join(".state.new"))?;
    remove_empty_dir(Path::new(STAGE))
}

/// Everything the install worker keeps besides its journal. A power cut can leave any part
/// of it, so nothing here may depend on another file still being there.
pub(super) fn clear_install_files() -> io::Result<()> {
    clear_install_files_at(Path::new(STAGE))
}

fn clear_install_files_at(stage: &Path) -> io::Result<()> {
    if !exists(stage)? {
        return Ok(());
    }
    for entry in fs::read_dir(stage)? {
        let entry = entry?;
        if !["state.json", ".state.new", "managed-install.json"]
            .iter()
            .any(|kept| entry.file_name() == *kept)
        {
            remove_state(&entry.path())?;
        }
    }
    Ok(())
}

/// Setup writes keys through temporary files next to their final place.
pub(super) fn clear_setup_leftovers(directory: &Path) -> io::Result<()> {
    if !exists(directory)? {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.len() == 10 && name.as_encoded_bytes().starts_with(b".tmp") {
            remove_state(&entry.path())?;
        }
    }
    Ok(())
}

pub(super) fn refuse_normal_install() -> Result<(), Error> {
    refuse_normal_install_at(Path::new("/"))
}

fn refuse_normal_install_at(root: &Path) -> Result<(), Error> {
    if normal_install_at(root)? {
        return Err(Error::Message(
            "This host already has a normal or hosted Pilot. Its installation was left in place.",
        ));
    }
    Ok(())
}

fn normal_install_at(root: &Path) -> io::Result<bool> {
    for path in [
        "etc/pilot",
        "var/lib/pilot",
        "run/pilot",
        "usr/bin/pilot",
        "usr/local/sbin/pilot",
        "etc/systemd/system/pilot.service",
        "run/systemd/system/pilot.service",
        "usr/lib/systemd/system/pilot.service",
        "lib/systemd/system/pilot.service",
    ] {
        if exists(&root.join(path))? {
            return Ok(true);
        }
    }
    Ok(root == Path::new("/")
        && systemctl_output(&["show", "--value", "--property=LoadState", "pilot.service"])
            .is_ok_and(|output| matches!(output.trim(), "loaded" | "masked")))
}

pub(super) fn check_managed_empty() -> Result<(), Error> {
    let [socket, worker] = WORKER_UNITS.map(|(name, _)| unit(name));
    for path in [
        socket.clone(),
        worker.clone(),
        temporary_path(&socket)?,
        temporary_path(&worker)?,
        unit("sockets.target.wants").join(WORKER_SOCKET),
        unit("multi-user.target.wants").join(WORKER_SERVICE),
        PathBuf::from(super::managed_install::SOCKET),
    ] {
        if exists(&path)? {
            return Err(Error::Message(
                "An existing data center install worker file was found.",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_empty() -> Result<(), Error> {
    let paths = [
        temporary_path(Path::new(BIN))?,
        PathBuf::from(BIN),
        PathBuf::from(CONFIG),
        PathBuf::from(STATE),
        PathBuf::from(SOCKET),
    ]
    .into_iter()
    .chain(UNITS.iter().map(|(name, _)| unit(name)))
    .chain(
        WANTS
            .iter()
            .map(|(dir, unit_name)| unit(dir).join(unit_name)),
    );
    for path in paths {
        if exists(&path)?
            || (path.starts_with("/etc/systemd/system") && exists(&temporary_path(&path)?)?)
        {
            return Err(Error::Message(
                "Pilot files or units already exist on this host. The existing installation was left in place.",
            ));
        }
    }
    if local_account()?.is_some() || local_group()?.is_some() {
        return Err(Error::Message(
            "The pilot user or group already exists. The existing account was left in place.",
        ));
    }
    Ok(())
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn safe_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_dir()
                && metadata.uid() == uid
                && metadata.gid() == gid
                && metadata.mode() & 0o777 == mode =>
        {
            Ok(true)
        }
        Ok(_) => Err(io::Error::other(
            "An installation directory has unexpected ownership or permissions.",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn directory(path: &Path, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let existing = match safe_dir(path, uid, gid, mode) {
        Ok(value) => value,
        Err(_)
            if safe_dir(path, 0, 0, mode).unwrap_or(false)
                && fs::read_dir(path)?.next().is_none() =>
        {
            chown(path, Some(uid), Some(gid))?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if !existing {
        fs::DirBuilder::new().mode(mode).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        chown(path, Some(uid), Some(gid))?;
        if let Some(parent) = path.parent() {
            File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

fn unit(name: &str) -> PathBuf {
    Path::new("/etc/systemd/system").join(name)
}

fn systemctl_output(args: &[&str]) -> io::Result<String> {
    let result = Command::new("/usr/bin/systemctl")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(
            "A systemd command failed. Check the Pilot units in the system journal.",
        ));
    }
    String::from_utf8(result.stdout).map_err(io::Error::other)
}

fn systemctl(args: &[&str]) -> io::Result<()> {
    systemctl_output(args).map(|_| ())
}

fn account_command(path: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(path)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "Could not manage the local Pilot account.",
        ));
    }
    Ok(())
}

fn local_account() -> io::Result<Option<(u32, u32)>> {
    let data = crate::assessment::read("/etc/passwd", 1024 * 1024)?;
    for line in data.lines() {
        let Some(fields) = line.strip_prefix("pilot:") else {
            continue;
        };
        let mut fields = fields.split(':');
        let uid = fields
            .nth(1)
            .and_then(|v| v.parse().ok())
            .ok_or_else(invalid)?;
        let gid = fields
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or_else(invalid)?;
        return Ok(Some((uid, gid)));
    }
    Ok(None)
}

fn local_group() -> io::Result<Option<u32>> {
    let data = crate::assessment::read("/etc/group", 1024 * 1024)?;
    for line in data.lines() {
        let Some(fields) = line.strip_prefix("pilot:") else {
            continue;
        };
        let mut fields = fields.split(':');
        let gid = fields
            .nth(1)
            .and_then(|v| v.parse().ok())
            .ok_or_else(invalid)?;
        return Ok(Some(gid));
    }
    Ok(None)
}

fn account() -> io::Result<(u32, u32)> {
    let account = match local_account()? {
        Some(account) => account,
        None => {
            account_command(
                "/usr/sbin/useradd",
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--no-log-init",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    "pilot",
                ],
            )?;
            local_account()?.ok_or_else(invalid)?
        }
    };
    if account.0 == 0 || local_group()? != Some(account.1) {
        return Err(io::Error::other("The Pilot user or group is invalid."));
    }
    Ok(account)
}

fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(invalid)?;
    Ok(path.with_file_name(format!(".{name}.pilot-assess-new")))
}

/// Remove a file that `put_file` wrote, and the copy a power cut can leave next to it.
pub(super) fn take_back_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    remove_file(&temporary_path(path)?)?;
    if fs::read(path).is_ok_and(|found| found == bytes) {
        remove_file(path)?;
    }
    Ok(())
}

pub(super) fn put_file(path: &Path, bytes: &[u8], gid: u32, mode: u32) -> io::Result<()> {
    let scratch = temporary_path(path)?;
    remove_file(&scratch)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.is_file()
            && metadata.uid() == 0
            && metadata.gid() == gid
            && metadata.mode() & 0o777 == mode
            && metadata.len() == bytes.len() as u64
            && fs::read(path)? == bytes
        {
            return Ok(());
        }
        return Err(io::Error::other(
            "An existing file differs from the Pilot installation.",
        ));
    }
    let parent = path.parent().ok_or_else(invalid)?;
    let mut temp = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&scratch)?;
    temp.write_all(bytes)?;
    chown(&scratch, Some(0), Some(gid))?;
    temp.set_permissions(fs::Permissions::from_mode(mode))?;
    temp.sync_all()?;
    fs::hard_link(&scratch, path)?;
    remove_file(&scratch)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn credentials(
    ca: Option<&Path>,
    cert: &Path,
    key: &Path,
    client_ca: &Path,
    renewed: &Path,
    identity: &Identity,
) -> Result<(Arc<ClientConfig>, Renewal), TlsError> {
    let (tls, renewal) = Renewal::load(ca, cert, key, client_ca, renewed, identity)?;
    Ok((tls, renewal.with_enrolled_key(key)?))
}

pub(super) fn verify_enrollment(
    pending: &Pending,
    settings: &Settings,
    enrollment: &Enrollment,
) -> Result<(), Error> {
    // Use unnamed temporary files inherited only by this process. An
    // interrupted verification leaves no private key or certificate copies.
    let ca = pending
        .console_ca
        .as_ref()
        .map(|pem| private_pem(pem))
        .transpose()?;
    let client_ca = private_pem(&enrollment.client_ca_pem)?;
    let cert = private_pem(&enrollment.certificate_pem)?;
    let key = private_pem(&pending.key_pem)?;
    let (tls, _) = credentials(
        ca.as_ref().map(|file| file.1.as_path()),
        &cert.1,
        &key.1,
        &client_ca.1,
        Path::new(STAGE).join("no-renewal").as_path(),
        &settings.identity,
    )?;
    drop(tls);
    Ok(())
}

pub(super) fn private_pem(pem: &str) -> io::Result<(File, PathBuf)> {
    use std::os::fd::AsRawFd;
    let mut file = tempfile::tempfile_in(STAGE)?;
    file.write_all(pem.as_bytes())?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    Ok((file, path))
}

pub(super) fn install(
    pending: &Pending,
    settings: &Settings,
    enrollment: &Enrollment,
) -> Result<(), Error> {
    install_files(pending, settings, enrollment, Path::new("/proc/self/exe"))?;
    if pending.install_pin_sha256.is_some() {
        let verified_at = pending.pin_verified_at.ok_or_else(invalid)?;
        let pin = enrollment.install_pin.as_deref().ok_or_else(invalid)?;
        super::managed_install::Pin::read(
            pin,
            pending.install_pin_sha256.as_deref().ok_or_else(invalid)?,
            &settings.identity,
            &settings.console,
            Some(verified_at),
        )
        .map_err(|_| invalid())?;
        for (name, contents) in WORKER_UNITS {
            put_file(&unit(name), contents.as_bytes(), 0, 0o644)?;
        }
    }
    systemctl(&["daemon-reload"])?;
    if pending.install_pin_sha256.is_some() {
        systemctl(&[
            "enable",
            "--now",
            COLLECTOR_SOCKET,
            WORKER_SOCKET,
            WORKER_SERVICE,
            SERVICE,
        ])?;
    } else {
        systemctl(&["enable", "--now", COLLECTOR_SOCKET, SERVICE])?;
    }
    Ok(())
}

fn install_files(
    pending: &Pending,
    settings: &Settings,
    enrollment: &Enrollment,
    binary: &Path,
) -> Result<(), Error> {
    let (uid, gid) = account()?;
    directory(Path::new(CONFIG), 0, gid, 0o750)?;
    directory(Path::new(STATE), uid, gid, 0o700)?;
    for (name, bytes) in [
        ("settings.json", json_bytes(settings)?.as_slice()),
        ("first.json", pending.first_report.get().as_bytes()),
        ("client.pem", enrollment.certificate_pem.as_bytes()),
        ("client-ca.pem", enrollment.client_ca_pem.as_bytes()),
        ("client.key", pending.key_pem.as_bytes()),
    ] {
        put_file(&config_path(name), bytes, gid, 0o640)?;
    }
    if let Some(ca) = &pending.console_ca {
        put_file(&config_path("console-ca.pem"), ca.as_bytes(), gid, 0o640)?;
    }
    let output = config_path("collector.json");
    if !exists(&output)? {
        put_file(&output, &[], gid, 0o640)?;
    }
    let mut executable = Vec::new();
    File::open(binary)?
        .take(MAX_BINARY_BYTES)
        .read_to_end(&mut executable)?;
    let existing = fs::metadata(binary)?;
    if existing.len() != executable.len() as u64 {
        return Err(io::Error::other("The Pilot binary exceeds the installation limit.").into());
    }
    if pending.binary_sha256.as_deref() != Some(hex::encode(Sha256::digest(&executable)).as_str()) {
        return Err(io::Error::other("Retry with the same Pilot release archive.").into());
    }
    put_file(Path::new(BIN), &executable, 0, 0o755)?;
    for (name, contents) in UNITS {
        put_file(&unit(name), contents.as_bytes(), 0, 0o644)?;
    }
    Ok(())
}

pub(super) fn mark_report_delivered() -> io::Result<()> {
    let path = state_path("delivered");
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    file.sync_all()?;
    File::open(STATE)?.sync_all()
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn remove_empty_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn binary_digest(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let copied = io::copy(&mut (&mut file).take(MAX_BINARY_BYTES + 1), &mut hash)?;
    if copied > MAX_BINARY_BYTES || !file.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(hex::encode(hash.finalize()))
}

fn remove_installed_binary(path: &Path, expected: Option<&str>) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    if !metadata.is_file()
        || expected.is_none_or(|digest| binary_digest(path).ok().as_deref() != Some(digest))
    {
        return Ok(false);
    }
    remove_file(path)?;
    Ok(true)
}

fn stop_unit(name: &str) -> io::Result<()> {
    if systemctl(&["stop", name]).is_ok() {
        return Ok(());
    }
    // Stopping an absent unit is harmless. An inactive unit, or one already
    // forgotten after its file was deleted, leaves no running process.
    let state = systemctl_output(&["show", "--value", "--property=ActiveState", name])?;
    if state
        .lines()
        .all(|line| matches!(line, "inactive" | "failed"))
    {
        Ok(())
    } else {
        Err(io::Error::other("Could not stop a Pilot assessment unit."))
    }
}

fn remove_state(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return remove_file(path);
    }
    // The Linux implementation opens directories by descriptor and does
    // not follow symlinks. The Pilot account cannot mount filesystems.
    fs::remove_dir_all(path)
}

pub(super) fn absent_wants_dirs() -> io::Result<[bool; 2]> {
    Ok([!exists(&unit(WANTS[0].0))?, !exists(&unit(WANTS[1].0))?])
}

/// The Pilot that a settings file names, even when a mistake makes the rest unreadable.
fn configured_pilot(raw: &str) -> Option<String> {
    if let Ok(table) = toml::from_str::<toml::Table>(raw) {
        return table
            .get("identity")?
            .get("pilot_id")?
            .as_str()
            .map(str::to_owned);
    }
    raw.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        let mut parts = value.split(['"', '\'']);
        let (_, id, _) = (parts.next()?, parts.next()?, parts.next()?);
        (name.trim() == "pilot_id").then(|| id.to_owned())
    })
}

/// Remove the hosted Pilot that an approved install added. Setup refused to start
/// on a server that already had one, so these paths belong to that install.
/// Its service always stops and its credentials always go. A Pilot that the settings clearly
/// name as another one is left alone. Returns the files that stay.
/// `settings` is the digest of the file that setup wrote, and `changed` lists edits already found.
pub(super) fn remove_managed_pilot(
    pilot_id: &str,
    settings: Option<&str>,
    changed: &[String],
) -> io::Result<Vec<String>> {
    const PILOT: &str = "pilot.service";
    const UNIT: &[u8] = include_bytes!("../../../../install/pilot.service");
    let config = Path::new("/etc/pilot");
    // Only the runtime setup of this install writes these.
    let remove_runtime_files = || {
        for name in [
            "hosted-lifecycle.token",
            "hosted-customer-delete.token",
            "hosted-trust-admin.token",
        ] {
            remove_file(&config.join(name))?;
        }
        let marker = config.join("datacenter-host");
        if !changed.iter().any(|path| Path::new(path) == marker) {
            remove_file(&marker)?;
        }
        Ok::<_, io::Error>(())
    };
    let mut kept = Vec::new();
    let mut keep = |path: &Path| kept.push(path.display().to_string());

    let path = config.join("pilot.toml");
    let keep_settings = match fs::read(&path) {
        Ok(bytes) => {
            let raw = String::from_utf8_lossy(&bytes);
            let named = configured_pilot(&raw);
            if named.as_deref().is_some_and(|named| named != pilot_id) {
                // Setup never replaces another Pilot, so its service and keys are not ours.
                // Refusing here would repeat this step without end.
                remove_runtime_files()?;
                keep(&path);
                keep(Path::new("/etc/pilot/"));
                return Ok(kept);
            }
            named.is_none()
                || toml::from_str::<toml::Table>(&raw).is_err()
                || settings.is_some_and(|digest| digest != hex::encode(Sha256::digest(&bytes)))
        }
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    };
    if keep_settings {
        keep(&path);
    }

    stop_unit(PILOT)?;
    if systemctl(&["disable", PILOT]).is_err() {
        remove_file(&unit("multi-user.target.wants").join(PILOT))?;
    }
    let path = unit(PILOT);
    if fs::read(&path).is_ok_and(|found| found == UNIT) {
        remove_file(&path)?;
    } else if exists(&path)? {
        keep(&path);
    }
    let overrides = unit("pilot.service.d/");
    if exists(&overrides)? {
        keep(&overrides);
    }
    systemctl(&["daemon-reload"])?;

    remove_state(Path::new("/var/lib/pilot"))?;
    remove_state(&config.join("hosted-enrollment.json.state"))?;
    for name in [
        "runtime.env",
        ".setup.lock",
        ".setup-in-progress",
        "pilot-client-ca.pem",
        "pilot-client.pem",
        "pilot-client.key",
        "console-ca.pem",
        "hosted-enrollment.json",
        "hosted-enrollment.json.authority.der",
    ] {
        remove_file(&config.join(name))?;
    }
    remove_runtime_files()?;
    if !keep_settings {
        remove_file(&config.join("pilot.toml"))?;
    }
    clear_setup_leftovers(config)?;
    match remove_empty_dir(config) {
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
            keep(Path::new("/etc/pilot/"));
        }
        result => result?,
    }
    Ok(kept)
}

pub(super) fn remove_managed() -> Result<(), Error> {
    let kept = super::managed_install::end_receipt_wait()?;
    if !kept.is_empty() {
        println!("Kept because they were changed or hold other files:");
        for item in kept {
            println!("  {item}");
        }
    }
    if !super::managed_install::can_unpair()? {
        return Err(Error::Message(if super::managed_install::cleaning()? {
            "Cleanup is still running. Wait a minute and try again."
        } else {
            "Finish the approved data center cleanup before disconnecting this Pilot."
        }));
    }
    for (name, contents) in WORKER_UNITS {
        let path = unit(name);
        if exists(&path)? {
            if !fs::symlink_metadata(&path)?.is_file() || fs::read(&path)? != contents.as_bytes() {
                return Err(Error::Message(
                    "The data center worker unit changed. Check it locally before removing Pilot.",
                ));
            }
            stop_unit(name)?;
            systemctl(&["disable", name])?;
            remove_file(&path)?;
        }
        remove_file(&temporary_path(&path)?)?;
    }
    Ok(())
}

pub(super) fn remove(binary_sha256: Option<&str>, created_wants_dirs: [bool; 2]) -> io::Result<()> {
    stop_unit(SERVICE)?;
    stop_unit(COLLECTOR_SOCKET)?;
    stop_unit("pilot-assess-collector@*.service")?;
    for ((target, service), created) in WANTS.into_iter().zip(created_wants_dirs) {
        let directory = unit(target);
        let link = directory.join(service);
        if fs::read_link(&link).is_ok_and(|destination| {
            destination == unit(service) || destination == Path::new("..").join(service)
        }) {
            remove_file(&link)?;
        }
        if created {
            match remove_empty_dir(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                Err(error) => return Err(error),
            }
        }
    }
    for (name, _) in UNITS {
        remove_file(&unit(name))?;
        remove_file(&temporary_path(&unit(name))?)?;
    }
    systemctl(&["daemon-reload"])?;

    for path in SERVICE_DROP_INS {
        if exists(Path::new(path))? {
            eprintln!("The systemd override folder {path} was kept.");
        }
    }
    remove_state(Path::new(CONFIG))?;
    remove_state(Path::new(STATE))?;
    let normal_present = normal_install_at(Path::new("/"))?;
    if let Some((uid, gid)) = local_account()? {
        if normal_present {
            eprintln!(
                "The pilot user and group were kept because a normal Pilot installation is present."
            );
        } else {
            if uid == 0 || local_group()? != Some(gid) {
                return Err(io::Error::other("The Pilot user or group is invalid."));
            }
            account_command("/usr/sbin/userdel", &["pilot"])?;
            if local_group()? == Some(gid) {
                account_command("/usr/sbin/groupdel", &["pilot"])?;
            }
        }
    } else if !normal_present && local_group()?.is_some() {
        // The power failed after the user was deleted and before its group was.
        account_command("/usr/sbin/groupdel", &["pilot"])?;
    }
    if normal_present && exists(Path::new(BIN))? {
        eprintln!(
            "The file /usr/local/bin/pilot was kept because a normal Pilot installation is present."
        );
    } else if !remove_installed_binary(Path::new(BIN), binary_sha256)? {
        eprintln!(
            "The file /usr/local/bin/pilot was kept because it does not match the installation receipt."
        );
    }
    remove_file(&temporary_path(Path::new(BIN))?)?;
    if normal_present {
        eprintln!(
            "If those are only files that a data center removal kept, delete /etc/pilot, \
             /etc/systemd/system/pilot.service and /usr/local/bin/pilot, then run \
             \"sudo userdel pilot\" before you connect this server again."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn refuses_a_host_with_a_normal_pilot() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("etc/pilot");
        fs::create_dir_all(&config).unwrap();
        let sentinel = config.join("pilot.toml");
        fs::write(&sentinel, "normal Pilot").unwrap();
        assert!(refuse_normal_install_at(root.path()).is_err());
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "normal Pilot");
    }

    #[test]
    fn only_a_clear_name_makes_it_another_pilot() {
        let named = |raw| configured_pilot(raw).unwrap_or_default();
        assert_eq!(named("[identity]\npilot_id = \"p1\"\n"), "p1");
        assert_eq!(named("pilot_id = \"p1\" # ours\nlog = debug\n"), "p1");
        // A half-written file, or one without an identity, proves nothing.
        for raw in [
            "[identity]\npilot_id = \"p",
            "log = debug\n",
            "[identity]\n",
            "",
        ] {
            assert_eq!(configured_pilot(raw), None);
        }
    }

    #[test]
    fn install_files_are_cleared_from_any_interrupted_state() {
        let stage = tempfile::tempdir().unwrap();
        let path = |name: &str| stage.path().join(name);
        // A power cut in an earlier attempt left this folder without its scripts.
        fs::create_dir_all(path("source/install")).unwrap();
        fs::create_dir_all(path(".tmpAbC123/inputs")).unwrap();
        for name in ["baseline.json", ".runtime-ownership-x", "runtime-admin"] {
            fs::write(path(name), "x").unwrap();
        }
        for name in ["state.json", "managed-install.json"] {
            fs::write(path(name), "kept").unwrap();
        }
        clear_install_files_at(stage.path()).unwrap();
        clear_install_files_at(stage.path()).unwrap();
        let mut left: Vec<_> = fs::read_dir(stage.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["managed-install.json", "state.json"]);
    }

    #[test]
    fn interrupted_setup_leaves_no_keys_or_service_policy() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| folder.path().join(name);
        fs::create_dir(path(".tmpAbC123")).unwrap();
        fs::write(path(".tmpAbC123/pilot-client.key"), "key").unwrap();
        fs::write(path(".tmpdir"), "the owner's").unwrap();
        clear_setup_leftovers(folder.path()).unwrap();
        assert!(!path(".tmpAbC123").exists() && path(".tmpdir").exists());

        let policy = path("policy-rc.d");
        fs::write(path(".policy-rc.d.pilot-assess-new"), "part").unwrap();
        fs::write(&policy, "ours").unwrap();
        take_back_file(&policy, b"ours").unwrap();
        assert!(!policy.exists() && !path(".policy-rc.d.pilot-assess-new").exists());
        fs::write(&policy, "the owner's").unwrap();
        take_back_file(&policy, b"ours").unwrap();
        assert!(policy.exists());
    }

    #[test]
    fn removal_preserves_a_changed_binary_and_never_traverses_state_links() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("pilot");
        fs::write(&binary, "original").unwrap();
        let expected = binary_digest(&binary).unwrap();
        fs::write(&binary, "replacement").unwrap();
        assert!(!remove_installed_binary(&binary, Some(&expected)).unwrap());
        assert_eq!(fs::read_to_string(&binary).unwrap(), "replacement");
        assert!(!remove_installed_binary(&binary, None).unwrap());
        assert!(remove_installed_binary(&binary, Some(&binary_digest(&binary).unwrap())).unwrap());
        let outside = root.path().join("outside");
        fs::write(&outside, "leave it").unwrap();
        let state = root.path().join("state");
        fs::create_dir_all(state.join("unexpected")).unwrap();
        fs::write(state.join("unexpected/extra"), "remove it").unwrap();
        std::os::unix::fs::symlink(&outside, state.join("unexpected/link")).unwrap();
        remove_state(&state).unwrap();
        assert!(!state.exists());
        assert_eq!(fs::read_to_string(outside).unwrap(), "leave it");
    }

    #[test]
    #[ignore = "connects and restarts a real systemd Pilot on a disposable offline host"]
    fn system_aliases_survive_restart_and_change_on_reconnect() {
        let binary =
            std::env::var_os("PILOT_ASSESS_PROOF_BINARY").expect("real built Pilot binary");
        let first = offline_connection(&binary, "first-account");
        let second = offline_connection(&binary, "second-account");
        assert_ne!(first.0, second.0, "host alias was reused");
        assert!(
            first.1.is_disjoint(&second.1),
            "a disk or partition alias was reused"
        );
        assert!(first.2.is_disjoint(&second.2), "an image alias was reused");
        println!(
            "The claim and installed reports use the same aliases across retry and restart. A new connection uses different aliases."
        );
    }

    type ReportAliases = (
        String,
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    );

    fn report_aliases(report: &serde_json::Value) -> ReportAliases {
        let hostname = report["system"]["hostname"].as_str().unwrap();
        assert!(hostname.starts_with("host-"));
        let mut disks = std::collections::BTreeSet::new();
        for disk in report["disks"].as_array().unwrap() {
            for row in std::iter::once(disk).chain(disk["partitions"].as_array().unwrap()) {
                let id = row["id"].as_str().unwrap();
                assert!(id.starts_with("disk-"));
                disks.insert(id.to_owned());
            }
        }
        let images: std::collections::BTreeSet<_> = report["images"]
            .as_array()
            .unwrap()
            .iter()
            .map(|image| {
                let name = image["name"].as_str().unwrap();
                assert!(name.starts_with("image-"));
                name.to_owned()
            })
            .collect();
        if std::env::var_os("PILOT_ASSESS_PROOF_IMAGE").is_some() {
            assert!(
                !images.is_empty(),
                "the test runtime image was not assessed"
            );
            assert!(!disks.is_empty(), "no disk was assessed");
        }
        (hostname.to_owned(), disks, images)
    }

    fn offline_connection(binary: &std::ffi::OsStr, account: &str) -> ReportAliases {
        use rcgen::PublicKeyData;
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, SanType,
        };

        assert!(super::load_pending().unwrap().is_none());
        let code = "fixture-assessment-pairing-code";
        let run_connect = || {
            Command::new(binary)
                .args([
                    "connect",
                    "--code",
                    code,
                    "--console",
                    "https://127.0.0.1:9",
                    "--gateway",
                    "wss://127.0.0.1:9/link",
                    "--hide-image-names",
                    "--yes",
                ])
                .output()
                .unwrap()
        };
        let first = run_connect();
        assert!(!first.status.success());
        assert!(String::from_utf8_lossy(&first.stderr).contains("The claim was interrupted"));
        let mut pending = super::load_pending().unwrap().unwrap();
        let stage_file = fs::metadata(state_record()).unwrap();
        assert_eq!(
            (
                stage_file.uid(),
                stage_file.gid(),
                stage_file.mode() & 0o777
            ),
            (0, 0, 0o600)
        );
        let first_report: serde_json::Value =
            serde_json::from_str(pending.first_report.get()).unwrap();
        let displayed = String::from_utf8(first.stdout).unwrap();
        assert!(
            displayed
                .lines()
                .any(|line| line == pending.first_report.get())
        );

        let tls_key = KeyPair::from_pem(&pending.key_pem).unwrap();
        let claim = super::super::claim_input(&pending, code, &tls_key).unwrap();
        let claim: serde_json::Value = serde_json::from_slice(&claim).unwrap();
        assert_eq!(claim["hostname"], first_report["system"]["hostname"]);
        assert!(claim.get("label_key").is_none());
        assert!(first_report.get("label_key").is_none());
        let expected = report_aliases(&first_report);

        let retry = run_connect();
        assert!(!retry.status.success());
        assert!(String::from_utf8_lossy(&retry.stderr).contains("The claim was interrupted"));
        let retried = super::load_pending().unwrap().unwrap();
        assert!(
            json_bytes(&pending).unwrap() == json_bytes(&retried).unwrap(),
            "the retry changed its approval or keys"
        );

        // Supply a locally signed receipt to resume the real installer on this
        // offline host. This exercises enrollment validation without a server.
        let identity = Identity {
            account_id: account.into(),
            pilot_id: "assessor".into(),
        };
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut cert = CertificateParams::default();
        cert.subject_alt_names = vec![SanType::URI(identity.san_uri().try_into().unwrap())];
        cert.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf = cert.signed_by(&tls_key, &issuer).unwrap();
        let enrollment = Enrollment {
            schema: "paperplanes.connect-claim-result.v1".into(),
            pilot_id: identity.pilot_id,
            account_id: identity.account_id,
            site: "Test fixture".into(),
            mode: "assess".into(),
            certificate_pem: leaf.pem(),
            client_ca_pem: issuer.pem(),
            gateway_url: pending.gateway_override.clone().unwrap(),
            confirm_phrase: super::super::confirm_phrase(&tls_key.subject_public_key_info())
                .unwrap(),
            install_pin: None,
        };
        super::super::validate_enrollment(
            &pending,
            &tls_key.subject_public_key_info(),
            &enrollment,
        )
        .unwrap();
        pending.enrollment = Some(enrollment);
        {
            let _lock = super::lock().unwrap();
            super::save_pending(&pending).unwrap();
        }

        let installed = run_connect();
        assert!(
            installed.status.success(),
            "local installation failed: {}",
            String::from_utf8_lossy(&installed.stderr)
        );
        let check = (|| -> Result<(), Error> {
            let key_file = fs::metadata(config_path("client.key"))?;
            let settings = fs::metadata(config_path("settings.json"))?;
            assert_eq!(
                (settings.uid(), settings.gid(), settings.mode() & 0o777),
                (key_file.uid(), key_file.gid(), key_file.mode() & 0o777)
            );
            let approved: serde_json::Value =
                super::read_json(config_path("first.json"), REPORT_BYTES)?;
            assert_eq!(expected, report_aliases(&approved));
            let service_pid = || {
                let output = Command::new("/usr/bin/systemctl")
                    .args(["show", "--value", "--property=MainPID", SERVICE])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let pid = String::from_utf8(output.stdout)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap();
                assert!(pid > 1, "the installed Pilot service was not running");
                pid
            };
            let before = service_pid();
            super::systemctl(&["restart", SERVICE])?;
            assert_ne!(service_pid(), before);
            let triggered = Command::new("/usr/sbin/runuser").args([
                "-u", "pilot", "--", "/usr/bin/python3", "-c",
                "import socket\ns=socket.socket(socket.AF_UNIX)\ns.settimeout(62)\ns.connect('/run/pilot-assess-trigger.sock')\nassert s.recv(1)==b'\\x01'",
            ]).status()?;
            assert!(
                triggered.success(),
                "the restarted installation did not collect a report"
            );
            let later: serde_json::Value =
                super::read_json(config_path("collector.json"), REPORT_BYTES)?;
            assert_eq!(expected, report_aliases(&later));
            assert!(
                later["started_at_ms"].as_u64().unwrap()
                    > approved["started_at_ms"].as_u64().unwrap()
            );
            Ok(())
        })();
        let removed = Command::new(binary)
            .args(["disconnect", "--remove"])
            .output()
            .unwrap();
        assert!(
            removed.status.success(),
            "removal failed: {}",
            String::from_utf8_lossy(&removed.stderr)
        );
        check.unwrap();
        expected
    }

    #[test]
    #[ignore = "installs a real systemd collector and service account on a disposable host"]
    fn system_install_and_remove() {
        let binary =
            std::env::var_os("PILOT_ASSESS_PROOF_BINARY").expect("real built Pilot binary");
        super::root().unwrap();
        let lock = super::lock().unwrap();
        super::refuse_normal_install().unwrap();
        super::check_empty().unwrap();
        assert!(super::load_pending().unwrap().is_none());
        let identity = Identity {
            account_id: "fixture".into(),
            pilot_id: "assessor".into(),
        };
        let console = url::Url::parse("https://console.example.invalid").unwrap();
        let gateway = url::Url::parse("wss://gateway.example.invalid").unwrap();
        let settings = Settings {
            label_key: crate::assessment::LabelKey::generate().unwrap(),
            console: console.clone(),
            gateway: gateway.clone(),
            identity: identity.clone(),
            hide_image_names: true,
            approved_at: pilot_proto::unix_ms(),
            report_sha256: String::new(),
            private_console: false,
            gateway_override: Some(gateway.clone()),
            install_pin_sha256: None,
        };
        let enrollment = Enrollment {
            schema: "paperplanes.connect-claim-result.v1".into(),
            pilot_id: identity.pilot_id,
            account_id: identity.account_id,
            site: "Test fixture".into(),
            mode: "assess".into(),
            certificate_pem: String::new(),
            client_ca_pem: String::new(),
            gateway_url: gateway,
            confirm_phrase: String::new(),
            install_pin: None,
        };
        let mut pending = Pending {
            label_key: settings.label_key.clone(),
            approved_at: settings.approved_at,
            code_sha256: String::new(),
            key_pem: String::new(),
            console,
            console_ca: None,
            first_report: serde_json::value::RawValue::NULL.to_owned(),
            machine_key: None,
            hostname: "fixture-host".into(),
            hide_image_names: true,
            enrollment: None,
            install_pin_sha256: None,
            requested_install_pin_sha256: None,
            pin_verified_at: None,
            gateway_override: None,
            binary_sha256: Some(binary_digest(Path::new(&binary)).unwrap()),
            created_wants_dirs: absent_wants_dirs().unwrap(),
            install_started: true,
            installed: false,
            replacing: false,
        };
        super::save_pending(&pending).unwrap();
        let test = (|| -> Result<(), Error> {
            super::install_files(&pending, &settings, &enrollment, Path::new(&binary))?;
            // Simulate a repeated local install phase without a gateway. The
            // production file installer must reuse the same receipt and user.
            super::install_files(&pending, &settings, &enrollment, Path::new(&binary))?;
            pending.installed = true;
            super::save_pending(&pending)?;
            fs::create_dir_all("/run/systemd/system/pilot-assess-collector@.service.d")?;
            fs::write(
                "/run/pilot-assess-write-proof.py",
                r#"
import errno
import os
import socket

for path in ("/run/pilot-assess-write-proof", "/var/lib/pilot-assess-write-proof"):
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as error:
        assert error.errno in (errno.EROFS, errno.EPERM, errno.EACCES)
    else:
        os.close(fd)
        os.unlink(path)
        raise AssertionError("unexpected write permission: " + path)

try:
    fd = os.open("/etc/shadow", os.O_RDONLY)
except OSError as error:
    assert error.errno in (errno.ENOENT, errno.EACCES, errno.EPERM)
else:
    os.close(fd)
    raise AssertionError("unexpected access to shadow")

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as local:
    local.connect("/run/systemd/journal/socket")
os.write(1, b"\x02")
"#,
            )?;
            fs::write(
                "/run/systemd/system/pilot-assess-collector@.service.d/proof.conf",
                "[Service]\nExecStartPost=/usr/bin/python3 /run/pilot-assess-write-proof.py\n",
            )?;
            super::systemctl(&["daemon-reload"])?;
            super::systemctl(&["enable", "--now", COLLECTOR_SOCKET])?;
            let status = Command::new("/usr/sbin/runuser").args([
                "-u", "pilot", "--", "/usr/bin/python3", "-c",
                "import socket\ns=socket.socket(socket.AF_UNIX)\ns.settimeout(62)\ns.connect('/run/pilot-assess-trigger.sock')\nassert s.recv(1)==b'\\x01'\nassert s.recv(1)==b'\\x02'",
            ]).status()?;
            if !status.success() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "The real collector did not answer.",
                )
                .into());
            }
            // Remove the unit file while it is still loaded. Removal must
            // stop the active socket by name and delete its enablement link.
            fs::remove_file(unit(COLLECTOR_SOCKET))?;
            for directory in [state_path("unexpected"), config_path("unexpected")] {
                fs::create_dir_all(&directory)?;
                fs::write(directory.join("file"), b"unused")?;
                std::os::unix::fs::symlink("/etc/passwd", directory.join("link"))?;
            }
            let collected: serde_json::Value =
                super::read_json(super::config_path("collector.json"), REPORT_BYTES)?;
            assert_eq!(collected["schema"], "paperplanes.host-assessment.v1");
            let file = fs::metadata(super::config_path("collector.json"))?;
            let age = file.modified()?.elapsed().map_err(io::Error::other)?;
            assert!(age < Duration::from_secs(60));
            Ok(())
        })();
        remove_file(Path::new(
            "/run/systemd/system/pilot-assess-collector@.service.d/proof.conf",
        ))
        .unwrap();
        remove_empty_dir(Path::new(
            "/run/systemd/system/pilot-assess-collector@.service.d",
        ))
        .unwrap();
        remove_file(Path::new("/run/pilot-assess-write-proof.py")).unwrap();
        let custom_drop_in = Path::new(SERVICE_DROP_INS[0]).join("customer.conf");
        let custom = "[Service]\nNice=5\n";
        fs::create_dir(Path::new(SERVICE_DROP_INS[0])).unwrap();
        fs::write(&custom_drop_in, custom).unwrap();
        drop(lock);
        let removed = Command::new(&binary)
            .args(["disconnect", "--remove"])
            .output()
            .unwrap();
        assert!(
            removed.status.success(),
            "removal command failed: {}",
            String::from_utf8_lossy(&removed.stderr)
        );
        assert!(String::from_utf8_lossy(&removed.stderr).contains(SERVICE_DROP_INS[0]));
        assert_eq!(fs::read_to_string(&custom_drop_in).unwrap(), custom);
        assert!(!Path::new(CONFIG).exists());
        assert!(!Path::new(STATE).exists());
        remove_file(&custom_drop_in).unwrap();
        remove_empty_dir(Path::new(SERVICE_DROP_INS[0])).unwrap();
        test.unwrap();
    }
}
