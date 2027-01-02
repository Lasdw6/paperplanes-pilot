//! Carries out an accepted install or removal, one journaled step at a time.
//! Every step can run again after an interruption. Formatting is the exception:
//! once its handoff is recorded, the disk is only ever checked, never written.

use super::worker::{Operation, Phase, Step, current, still_ready, update};
use super::{Preparation, Wire, certificate, disk, prepare, sha256, text};
use crate::datacenter::{Pending, install, invalid};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::{ErrorCode, unix_ms};
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

const STAGE: &str = "/var/lib/pilot-assess-install";
const POLICY: &str = "/usr/sbin/policy-rc.d";
const READY: &str = "/run/pilot-datacenter-ready";
const RUNTIME: &str = "http://127.0.0.1:8080";
const DOWNLOADS: &str = "https://github.com/Lasdw6/Paperplanes/releases/download";
const SOURCE_ARCHIVE: &str = "paperplanes-datacenter-source.tar.gz";
/// Loaded by the proxy that runs now. systemd deletes this folder when the proxy stops.
const PROXY_STATE: &str = "/run/paperplanes-datacenter-proxy";
/// A paused plan older than this needs a new approval before it can format the disk.
const PLAN_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const PATH_ENV: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// The staged release, its unpacked image and the installed copies on the OS disk.
const OS_HEADROOM: u64 = 12 * 1024 * 1024 * 1024;
const SANDBOXES: &str = "/var/lib/paperplanes-sandboxes";
const UNITS: [&str; 5] = [
    "var-lib-paperplanes\\x2dsandboxes.mount",
    "paperplanes-datacenter-guard.service",
    "paperplanes-node.service",
    "paperplanes-server.service",
    "paperplanes-datacenter-proxy.service",
];

#[derive(Debug)]
pub(super) struct Failure {
    pub(super) code: &'static str,
    /// Needs a person on the server. Resume must not repeat this step.
    pub(super) recovery: bool,
    /// Waits for something outside this server. The step runs again by itself at this time.
    pub(super) retry_at_ms: Option<u64>,
    pub(super) detail: String,
}

pub(super) fn fail(code: &'static str) -> impl FnOnce(io::Error) -> Failure {
    move |error| Failure {
        code,
        recovery: false,
        retry_at_ms: None,
        detail: error.to_string(),
    }
}

pub(super) fn refused(code: &'static str) -> impl FnOnce(ErrorCode) -> Failure {
    move |error| Failure {
        code,
        recovery: false,
        retry_at_ms: None,
        detail: format!("{error:?}"),
    }
}

pub(super) fn denied(code: &'static str, detail: &str) -> Failure {
    Failure {
        code,
        recovery: false,
        retry_at_ms: None,
        detail: detail.into(),
    }
}

pub(super) fn staged(name: &str) -> PathBuf {
    Path::new(STAGE).join(name)
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", PATH_ENV)
        .env("LC_ALL", "C.UTF-8")
        .env("HOME", "/root")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("NEEDRESTART_SUSPEND", "1")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Output goes to the worker's own system journal, never to the Console.
pub(super) async fn run(program: &str, args: &[&str], limit: Duration) -> io::Result<()> {
    let status = timeout(limit, command(program).args(args).status())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if !status.success() {
        return Err(io::Error::other(format!("{program} stopped with {status}")));
    }
    Ok(())
}

pub(super) async fn output(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = timeout(
        Duration::from_secs(30),
        command(program).args(args).output(),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} stopped with {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

async fn host(args: &[&str]) -> io::Result<()> {
    let script = staged("source/install/datacenter-host.sh");
    let mut all = vec![script.to_str().ok_or_else(invalid)?];
    all.extend(args);
    run("/usr/bin/bash", &all, Duration::from_secs(600)).await
}

/// The exit status and the lines a host step prints for the worker.
async fn host_answer(args: &[&str]) -> io::Result<(Option<i32>, Vec<String>)> {
    let answer = command("/usr/bin/bash")
        .arg(staged("source/install/datacenter-host.sh"))
        .args(args)
        .stderr(Stdio::inherit())
        .output();
    let answer = timeout(Duration::from_secs(600), answer)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let lines = String::from_utf8_lossy(&answer.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    Ok((answer.status.code(), lines))
}

/// Run a removal step and remember what it kept, so the owner can be shown the list.
async fn host_keeps(step: &str) -> io::Result<()> {
    let (code, kept) = host_answer(&[step]).await?;
    if code != Some(0) {
        return Err(io::Error::other(format!("{step} stopped with {code:?}")));
    }
    remember_kept(kept)
}

fn remember_kept(kept: Vec<String>) -> io::Result<()> {
    for item in &kept {
        tracing::info!(item, "kept on this server");
    }
    update(|saved| saved.keep(kept))
}

fn file_sha256(path: &Path) -> io::Result<String> {
    install::binary_digest(path)
}

/// Replace a worker input. The content is private until a step publishes it.
pub(super) fn put(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(invalid)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()
}

fn private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

/// A random bearer that stays on this server. It survives a retry.
fn secret(name: &str) -> io::Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let path = staged(name);
    if !path.try_exists()? {
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("no random bytes"))?;
        put(&path, format!("{}\n", hex::encode(bytes)).as_bytes())?;
    }
    let value = fs::read_to_string(path)?;
    let value = value.trim_end();
    if !super::is_sha256(value) {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

pub(super) fn plan(operation: &Operation) -> Result<&Value, Failure> {
    operation
        .plan
        .as_ref()
        .ok_or_else(|| denied("local_recovery_required", "missing plan"))
}

pub(super) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, Failure> {
    value[name]
        .as_str()
        .ok_or_else(|| denied("local_recovery_required", name))
}

/// Run the saved step once and return the phase and step that follow it.
pub(super) async fn step(
    operation: &Operation,
    pending: &Pending,
) -> Result<(Phase, Step), Failure> {
    let plan = plan(operation)?;
    if !operation.format_handoff_recorded && too_old(plan, unix_ms()) {
        return Err(denied(
            "disk_changed",
            "the approval is more than a day old",
        ));
    }
    // A restart can resume here before the server has mounted the disk.
    if matches!(
        operation.step,
        Step::InstallRuntime
            | Step::ConfigureGuard
            | Step::ConfigureHttps
            | Step::RunCanary
            | Step::EnrollManaged
    ) {
        let mounted = run(
            "/usr/bin/systemctl",
            &["start", UNITS[0]],
            Duration::from_secs(120),
        )
        .await;
        if let Err(error) = mounted {
            let failure = fail("disk_mount_failed")(error);
            return Err(with_reason(failure, plan, pending, false).await);
        }
    }
    Ok(match operation.step {
        Step::Accept if operation.wire() == Wire::V2 => (Phase::Staging, Step::CheckingAddress),
        Step::Accept => {
            // Checked again right before the disk step. Failing here, not in the
            // approval request, shows the owner the reason and lets them resume.
            prepare::verify_certificate(field(&plan["data"], "hostname")?)
                .await
                .map_err(refused("tls_invalid"))?;
            (Phase::Staging, Step::StageArtifacts)
        }
        Step::CheckingAddress => {
            certificate::register(operation).await?;
            (Phase::Staging, Step::StageArtifacts)
        }
        Step::StageArtifacts => {
            stage_artifacts(plan).await?;
            if operation.wire() == Wire::V2 {
                certificate::download(plan).await?;
                // A release that cannot use this proxy stops here, long before the disk.
                host(&["managed-address"])
                    .await
                    .map_err(fail("release_mismatch"))?;
            }
            (Phase::Staging, Step::InstallPackages)
        }
        Step::InstallPackages => {
            install_packages(operation, plan).await?;
            let next = match operation.wire() {
                Wire::V1 => Step::CheckDisk,
                Wire::V2 => Step::PublishingDns,
            };
            (Phase::Staging, next)
        }
        Step::PublishingDns => {
            certificate::seen_everywhere(operation)?;
            certificate::published(operation, &plan["data"]).await?;
            (Phase::Staging, Step::IssuingCertificate)
        }
        Step::IssuingCertificate => {
            certificate::issue(operation).await?;
            (Phase::Staging, Step::CheckingHttps)
        }
        Step::CheckingHttps => {
            let done = certificate::confirmed(operation).await?;
            let next = if done {
                Step::CheckDisk
            } else {
                Step::CheckingHttps
            };
            (Phase::Staging, next)
        }
        // Another key than the confirmed one needs a new outside check first.
        Step::CheckDisk
            if operation.wire() == Wire::V2 && !certificate::confirmed(operation).await? =>
        {
            (Phase::Staging, Step::CheckingHttps)
        }
        Step::CheckDisk => {
            check_disk(operation, plan, pending).await?;
            (Phase::Formatting, Step::FormatDisk)
        }
        Step::FormatDisk => {
            format_disk(operation, plan, pending).await?;
            (Phase::Mounted, Step::MountDisk)
        }
        Step::MountDisk => {
            let uuid = field(&plan["disk"], "filesystem_uuid")?;
            if let Err(error) = host(&["mount", uuid]).await {
                let failure = fail("disk_mount_failed")(error);
                return Err(with_reason(failure, plan, pending, false).await);
            }
            (Phase::Installing, Step::InstallRuntime)
        }
        Step::InstallRuntime => {
            install_runtime(operation, plan, pending).await?;
            (Phase::Installing, Step::ConfigureGuard)
        }
        Step::ConfigureGuard => {
            host(&["guard"]).await.map_err(fail("firewall_conflict"))?;
            renew_guard(operation).await?;
            (Phase::Installing, Step::ConfigureHttps)
        }
        Step::ConfigureHttps => {
            configure_https(operation, plan).await?;
            (Phase::Verifying, Step::RunCanary)
        }
        Step::RunCanary => {
            if !canary(operation, plan, pending).await? {
                host(&["close-profiles"])
                    .await
                    .map_err(fail("firewall_conflict"))?;
                update(|saved| saved.set_internet(false, Some("guard_unverified")))
                    .map_err(fail("local_recovery_required"))?;
                return Ok((Phase::Installing, Step::InstallRuntime));
            }
            (Phase::Verifying, Step::EnrollManaged)
        }
        Step::EnrollManaged => {
            enroll(operation, plan, pending).await?;
            (Phase::LocalComplete, Step::Activate)
        }
        // Stopped after the last local step. The Console finishes the rest.
        Step::Activate => (Phase::LocalComplete, Step::Activate),
        _ => return Err(denied("local_recovery_required", "unexpected step")),
    })
}

fn too_old(plan: &Value, now: u64) -> bool {
    plan["issued_at_ms"]
        .as_u64()
        .is_none_or(|issued| now.saturating_sub(issued) > PLAN_AGE_MS)
}

pub(super) async fn download(url: &str, path: &Path, digest: &str) -> Result<(), Failure> {
    // A file with the approved digest is good wherever it came from, so a
    // server without a route to the release host can be given the files.
    if path.try_exists().map_err(fail("release_unavailable"))? {
        if file_sha256(path).is_ok_and(|found| found == digest) {
            return Ok(());
        }
        fs::remove_file(path).map_err(fail("release_unavailable"))?;
    }
    let part = path.with_added_extension("part");
    run(
        "/usr/bin/curl",
        &[
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "4",
            "--connect-timeout",
            "20",
            "--max-filesize",
            "4294967296",
            "--output",
            part.to_str().unwrap_or_default(),
            url,
        ],
        Duration::from_secs(1800),
    )
    .await
    .map_err(fail("release_unavailable"))?;
    if file_sha256(&part).map_err(fail("release_unavailable"))? != digest {
        let _ = fs::remove_file(&part);
        return Err(denied("release_mismatch", url));
    }
    fs::rename(&part, path).map_err(fail("release_unavailable"))
}

async fn stage_artifacts(plan: &Value) -> Result<(), Failure> {
    let space = rustix::fs::statvfs(STAGE)
        .map_err(|error| denied("os_space_insufficient", &error.to_string()))?;
    let runtime = &plan["runtime"];
    let source = staged("source");
    if !source.try_exists().map_err(fail("os_space_insufficient"))?
        && space.f_bavail.saturating_mul(space.f_frsize) < OS_HEADROOM
    {
        return Err(denied("os_space_insufficient", "less than 12 GiB free"));
    }
    let cache = staged("artifacts");
    private_directory(&cache).map_err(fail("os_space_insufficient"))?;
    let base = format!("{DOWNLOADS}/{}", field(runtime, "tag")?);
    let archive = cache.join(SOURCE_ARCHIVE);
    download(
        &format!("{base}/{SOURCE_ARCHIVE}"),
        &archive,
        field(runtime, "source_archive_sha256")?,
    )
    .await?;
    let sums = cache.join("SHA256SUMS");
    download(
        &format!("{base}/SHA256SUMS"),
        &sums,
        field(runtime, "checksums_sha256")?,
    )
    .await?;
    for line in fs::read_to_string(&sums)
        .map_err(fail("release_mismatch"))?
        .lines()
    {
        let (digest, name) = line
            .split_once("  ")
            .filter(|(digest, name)| super::is_sha256(digest) && plain_name(name))
            .ok_or_else(|| denied("release_mismatch", "unexpected SHA256SUMS line"))?;
        // Only upgrades of a running host use this archive.
        if name.starts_with("paperplanes-host-upgrade-") {
            continue;
        }
        download(&format!("{base}/{name}"), &cache.join(name), digest).await?;
    }
    if !source.try_exists().map_err(fail("release_mismatch"))? {
        let unpacked = tempfile::tempdir_in(STAGE).map_err(fail("os_space_insufficient"))?;
        run(
            "/usr/bin/tar",
            &[
                "--extract",
                "--gzip",
                "--no-same-owner",
                "--file",
                archive.to_str().unwrap_or_default(),
                "--directory",
                unpacked.path().to_str().unwrap_or_default(),
            ],
            Duration::from_secs(120),
        )
        .await
        .map_err(fail("release_mismatch"))?;
        for (name, expected) in [
            ("install.sh", &runtime["installer_sha256"]),
            ("datacenter-guard.sh", &plan["guard_sha256"]),
            ("datacenter-hosted.sh", &plan["proxy_sha256"]),
        ] {
            let found = file_sha256(&unpacked.path().join("install").join(name))
                .map_err(fail("release_mismatch"))?;
            if *expected != found {
                return Err(denied("release_mismatch", name));
            }
        }
        rustix::fs::sync();
        fs::rename(unpacked.keep(), &source).map_err(fail("release_mismatch"))?;
    }
    let manifest: Value = File::open(source.join("images/manifest.json"))
        .and_then(|file| serde_json::from_reader(file).map_err(io::Error::other))
        .map_err(fail("release_mismatch"))?;
    let firecracker = &manifest["firecracker"];
    download(
        field(firecracker, "url")?,
        &cache.join("firecracker.tgz"),
        field(firecracker, "sha256")?,
    )
    .await?;
    host(&["baseline"])
        .await
        .map_err(fail("local_recovery_required"))
}

fn plain_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

async fn installed(package: &Value) -> bool {
    let (Some(name), Some(version)) = (package["name"].as_str(), package["version"].as_str())
    else {
        return false;
    };
    output(
        "/usr/bin/dpkg-query",
        &["-W", "-f=${db:Status-Status} ${Version}", name],
    )
    .await
    .is_ok_and(|found| found == format!("installed {version}").as_bytes())
}

async fn install_packages(operation: &Operation, plan: &Value) -> Result<(), Failure> {
    let packages = plan["packages"]
        .as_array()
        .ok_or_else(|| denied("package_plan_changed", "missing packages"))?;
    // Files that a package wrote while it was set up can be torn by a power cut, and dpkg still
    // calls it installed. So a repeat installs every approved package again.
    let repeated = operation.packages_started;
    let mut missing = Vec::new();
    for package in packages {
        if repeated || !installed(package).await {
            missing.push(package);
        }
    }
    if missing.is_empty() {
        return finish_packages(packages).await;
    }
    // Once the approved transaction started, the simulation naturally differs.
    // Only the exact approved files may finish it.
    if !repeated
        && Value::Array(
            prepare::package_plan(operation.wire())
                .await
                .map_err(refused("package_plan_changed"))?,
        ) != plan["packages"]
    {
        return Err(denied("package_plan_changed", "new package simulation"));
    }
    let directory = staged("packages");
    private_directory(&directory).map_err(fail("package_plan_changed"))?;
    let mut files = Vec::new();
    for package in &missing {
        let digest = field(package, "sha256")?;
        let name = field(package, "name")?;
        let path = directory.join(format!("{name}.deb"));
        if !file_sha256(&path).is_ok_and(|found| found == digest) {
            let fetch = tempfile::tempdir_in(&directory).map_err(fail("package_plan_changed"))?;
            let request = format!("{name}={}", field(package, "version")?);
            let mut apt = command("/usr/bin/apt-get");
            apt.current_dir(fetch.path())
                .args(prepare::APT_OPTIONS)
                .args(["download", &request]);
            let done = timeout(Duration::from_secs(300), apt.status())
                .await
                .map_err(|_| denied("package_plan_changed", "download timed out"))?
                .map_err(fail("package_plan_changed"))?;
            let fetched = fs::read_dir(fetch.path())
                .map_err(fail("package_plan_changed"))?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .find(|file| file_sha256(file).is_ok_and(|found| found == digest));
            let Some(fetched) = fetched.filter(|_| done.success()) else {
                return Err(denied("package_plan_changed", &request));
            };
            File::open(&fetched)
                .and_then(|file| file.sync_all())
                .and_then(|()| fs::rename(fetched, &path))
                .map_err(fail("package_plan_changed"))?;
        }
        files.push(path);
    }
    File::open(&directory)
        .and_then(|folder| folder.sync_all())
        .map_err(fail("package_plan_changed"))?;
    check_formatter(&directory)
        .await
        .map_err(fail("package_plan_changed"))?;
    update(|saved| saved.packages_started = true).map_err(fail("package_plan_changed"))?;
    // Keep new services stopped, but never replace a policy the owner already has.
    install::put_file(Path::new(POLICY), POLICY_BODY, 0, 0o755)
        .map_err(fail("package_plan_changed"))?;
    let mut apt = command("/usr/bin/apt-get");
    apt.args([
        "install",
        "--yes",
        "--no-install-recommends",
        "--no-remove",
        // No package sources, so only the approved files can be installed.
        "-o",
        "Dir::Etc::sourcelist=/dev/null",
        "-o",
        "Dir::Etc::sourceparts=/dev/null",
        "-o",
        "Dir::State::lists=/var/lib/pilot-assess-install/apt/none",
        "-o",
        "APT::Sandbox::User=root",
        "-o",
        "DPkg::Lock::Timeout=300",
        "-o",
        "Dpkg::Options::=--force-confold",
    ])
    .args(repeated.then_some("--reinstall"))
    .args(&files);
    // The worker's private umask must not leak into packaged files.
    unsafe {
        apt.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    // Only repair a transaction this install started.
    let configured = if repeated {
        run(
            "/usr/bin/dpkg",
            &["--configure", "--pending"],
            Duration::from_secs(300),
        )
        .await
    } else {
        Ok(())
    };
    let done = match configured {
        Ok(()) => timeout(Duration::from_secs(900), apt.status())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
            .and_then(|status| status),
        Err(error) => Err(error),
    };
    install::take_back_file(Path::new(POLICY), POLICY_BODY)
        .map_err(fail("package_plan_changed"))?;
    if !done.map_err(fail("package_plan_changed"))?.success() {
        return Err(denied("package_plan_changed", "package install failed"));
    }
    finish_packages(packages).await
}

const POLICY_BODY: &[u8] =
    b"#!/bin/sh\n# Paperplanes install: keep new services stopped\nexit 101\n";

/// Only one build of the formatter is proven. Find out before the first package is installed.
async fn check_formatter(packages: &Path) -> io::Result<()> {
    let package = packages.join("xfsprogs.deb");
    let unpacked = tempfile::tempdir_in(packages)?;
    let mut formatter = PathBuf::from("/usr/sbin/mkfs.xfs");
    if package.try_exists()? {
        run(
            "/usr/bin/dpkg-deb",
            &[
                "--extract",
                package.to_str().ok_or_else(invalid)?,
                unpacked.path().to_str().ok_or_else(invalid)?,
            ],
            Duration::from_secs(60),
        )
        .await?;
        formatter = ["usr/sbin/mkfs.xfs", "sbin/mkfs.xfs"]
            .map(|path| unpacked.path().join(path))
            .into_iter()
            .find(|path| path.is_file())
            .ok_or_else(invalid)?;
    }
    #[cfg(target_arch = "x86_64")]
    super::formatter::qualified_at(&formatter)?;
    #[cfg(not(target_arch = "x86_64"))]
    let _ = formatter;
    Ok(())
}

async fn finish_packages(packages: &[Value]) -> Result<(), Failure> {
    install::take_back_file(Path::new(POLICY), POLICY_BODY)
        .map_err(fail("package_plan_changed"))?;
    for package in packages {
        if !installed(package).await {
            return Err(denied(
                "package_plan_changed",
                field(package, "name").unwrap_or_default(),
            ));
        }
    }
    // The stock nginx service would take port 80 at the next boot. Ours has its own unit.
    if packages
        .iter()
        .any(|package| package["name"] == "nginx-light")
    {
        run(
            "/usr/bin/systemctl",
            &["disable", "nginx.service"],
            Duration::from_secs(60),
        )
        .await
        .map_err(fail("package_plan_changed"))?;
    }
    Ok(())
}

fn report(operation: &Operation) -> Result<Value, Failure> {
    let prep = Preparation::from_response(operation.wire(), &operation.prep)
        .map_err(refused("local_recovery_required"))?;
    super::report_json(&prep.report)
        .ok_or_else(|| denied("local_recovery_required", "saved report"))
}

/// Say why the approved disk is refused, when the owner can change that on the server.
async fn with_reason(failure: Failure, plan: &Value, pending: &Pending, settings: bool) -> Failure {
    let code = disk::refusal(&plan["disk"], &pending.label_key, settings).await;
    Failure {
        code: code.unwrap_or(failure.code),
        ..failure
    }
}

async fn check_disk(operation: &Operation, plan: &Value, pending: &Pending) -> Result<(), Failure> {
    if operation.wire() == Wire::V1 {
        prepare::verify_certificate(field(&plan["data"], "hostname")?)
            .await
            .map_err(refused("tls_invalid"))?;
    }
    #[cfg(target_arch = "x86_64")]
    super::formatter::qualified().map_err(fail("package_plan_changed"))?;
    let selected = &plan["disk"];
    let observed = disk::eligible(&report(operation)?, &pending.label_key)
        .await
        .or_else(|refusal| match refusal.code {
            // The approved disk is no longer among the empty ones.
            ErrorCode::RuntimeConflict => Ok(Vec::new()),
            _ => Err(denied("disk_ineligible", "a disk could not be read")),
        })?;
    if !observed.iter().any(|disk| disk::same(disk, selected)) {
        let failure = denied("disk_changed", "no disk matches the approved one");
        return Err(with_reason(failure, plan, pending, true).await);
    }
    Ok(())
}

async fn format_disk(
    operation: &Operation,
    plan: &Value,
    pending: &Pending,
) -> Result<(), Failure> {
    let uncertain = |error: io::Error| Failure {
        code: "disk_format_uncertain",
        recovery: true,
        retry_at_ms: None,
        detail: error.to_string(),
    };
    let key = pending.label_key.clone();
    let selected = plan["disk"].clone();
    if operation.format_handoff_recorded {
        return disk::formatted(&selected, &key, disk::Stage::Formatted)
            .await
            .map(drop)
            .map_err(uncertain);
    }
    let report = report(operation)?;
    let approved = selected.clone();
    let formatter_key = key.clone();
    // The formatter is traced, so every call has to come from one thread.
    let result = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(disk::format(
            &report,
            &approved,
            &formatter_key,
            || update(|saved| saved.format_handoff_recorded = true),
        ))
    })
    .await
    .map_err(|error| uncertain(io::Error::other(error)))?;
    if let Err(error) = result {
        let started = current()
            .ok()
            .flatten()
            .is_none_or(|saved| saved.format_handoff_recorded);
        return Err(if started {
            uncertain(error)
        } else {
            with_reason(fail("disk_changed")(error), plan, pending, true).await
        });
    }
    disk::formatted(&selected, &key, disk::Stage::Formatted)
        .await
        .map(drop)
        .map_err(uncertain)
}

/// Runs before every mount, including at boot.
pub(in crate::datacenter) async fn check_before_mount() -> io::Result<()> {
    let operation = current()?.ok_or_else(invalid)?;
    let pending = install::load_pending()?.ok_or_else(invalid)?;
    let plan = operation.plan.as_ref().ok_or_else(invalid)?;
    if !operation.format_handoff_recorded
        || matches!(operation.phase, Phase::Removed | Phase::Cancelled)
    {
        return Err(invalid());
    }
    // Before the first sandbox, another way to the drive is a reason to stop.
    let stage = if operation.completion.is_some() || operation.phase == Phase::Removing {
        disk::Stage::SetUp
    } else {
        disk::Stage::Setup
    };
    disk::formatted(&plan["disk"], &pending.label_key, stage)
        .await
        .map(drop)
}

/// Allows sleep on the new server. Earlier runtime installers refuse options they do not know.
fn sleep_option(installer: &str) -> Option<&'static str> {
    installer
        .contains("--sleep-enabled")
        .then_some("--sleep-enabled")
}

async fn install_runtime(
    operation: &Operation,
    plan: &Value,
    pending: &Pending,
) -> Result<(), Failure> {
    let bad = "release_mismatch";
    let internet = match operation.internet_profile {
        Some(chosen) => chosen,
        None => {
            let (enabled, reason) = if plan["internet_enabled"] != true {
                (false, Some("owner_selected_off"))
            } else if route_scope()
                .await
                .is_some_and(|scope| plan["route_scope_sha256"] == scope.digest())
            {
                (true, None)
            } else {
                (false, Some("route_scope_changed"))
            };
            update(|saved| saved.set_internet(enabled, reason))
                .map_err(fail("local_recovery_required"))?;
            enabled
        }
    };
    let prep =
        Preparation::from_response(operation.wire(), &operation.prep).map_err(refused(bad))?;
    let (name, digest) = if internet {
        ("profiles_bytes", "profiles_sha256")
    } else {
        ("profiles_off_bytes", "profiles_off_sha256")
    };
    let bytes = super::decode(text(&prep.value[name]).map_err(refused(bad))?, 6144)
        .map_err(refused(bad))?;
    if plan[digest] != sha256(&bytes) {
        return Err(denied(bad, digest));
    }
    let profiles: Vec<Box<serde_json::value::RawValue>> =
        serde_json::from_slice(&bytes).map_err(|_| denied(bad, name))?;
    let inputs = staged("inputs");
    if inputs.try_exists().map_err(fail(bad))? {
        fs::remove_dir_all(&inputs).map_err(fail(bad))?;
    }
    private_directory(&inputs).map_err(fail(bad))?;
    let folder = inputs.join("profiles");
    private_directory(&folder).map_err(fail(bad))?;
    for profile in profiles {
        let id: Value = serde_json::from_str(profile.get()).map_err(|_| denied(bad, name))?;
        let id = field(&id, "id")?;
        // The approved bytes are installed exactly as signed.
        put(&folder.join(format!("{id}.json")), profile.get().as_bytes()).map_err(fail(bad))?;
    }
    let tokens = json!([
        {"scope": "operate", "sha256": sha256(secret("runtime-operate").map_err(fail(bad))?)},
        {"scope": "admin", "sha256": sha256(secret("runtime-admin").map_err(fail(bad))?)},
    ]);
    let token_file = inputs.join("tokens.json");
    put(&token_file, tokens.to_string().as_bytes()).map_err(fail(bad))?;
    let trust = operation
        .enrollment
        .as_ref()
        .ok_or_else(|| denied(bad, "enrollment"))?;
    let trust =
        super::decode(field(trust, "hosted_trust_bytes")?, 96 * 1024).map_err(refused(bad))?;
    put(&inputs.join("hosted-trust.json"), &trust).map_err(fail(bad))?;
    let plan_sha256 = operation.plan_sha256.as_deref().unwrap_or_default();
    let probe_token = field(&prep.value, "probe_token")?;
    let mut stage = json!({
        "filesystem_uuid": plan["disk"]["filesystem_uuid"],
        "hosted_trust_sha256": plan["hosted_trust_sha256"],
        "console_origin": pending.console.origin().ascii_serialization(),
        "probe_token": probe_token,
        "probe_digest": probe_digest(probe_token, plan_sha256),
    });
    if operation.wire() == Wire::V2 {
        stage["managed_address"] = true.into();
    }
    let stage_file = inputs.join("stage.json");
    put(&stage_file, stage.to_string().as_bytes()).map_err(fail(bad))?;
    let reserve = field(plan, "runtime_reserve_bytes")?
        .parse::<u64>()
        .map_err(|_| denied(bad, "reserve"))?
        .div_ceil(1024 * 1024)
        .to_string();
    let path = |value: &Path| value.to_str().map(str::to_owned).unwrap_or_default();
    let installer = staged("source/install/install.sh");
    let source = fs::read_to_string(&installer).map_err(fail(bad))?;
    let (installer, artifacts, folder, token_file) = (
        path(&installer),
        path(&staged("artifacts")),
        path(&folder),
        path(&token_file),
    );
    let stage_file = path(&stage_file);
    let max_sandboxes = plan["max_sandboxes"].to_string();
    let mut arguments = vec![
        installer.as_str(),
        "--managed-staging",
        &stage_file,
        "--release",
        field(&plan["runtime"], "tag")?,
        "--release-checksums-sha256",
        field(&plan["runtime"], "checksums_sha256")?,
        "--release-artifacts-dir",
        &artifacts,
        "--max-sandboxes",
        &max_sandboxes,
        "--disk-reserve-mib",
        &reserve,
        "--profiles-dir",
        &folder,
        "--token-config",
        &token_file,
    ];
    arguments.extend(sleep_option(&source));
    run("/usr/bin/bash", &arguments, Duration::from_secs(1500))
        .await
        .map_err(fail(bad))
}

pub(super) fn probe_digest(token: &str, plan_sha256: &str) -> String {
    sha256(format!(
        "paperplanes.datacenter-install-probe.v1\n{token}\n{plan_sha256}"
    ))
}

pub(super) struct RouteScope {
    uplink: String,
    address: String,
    gateway: String,
    prefixes: Vec<String>,
}

impl RouteScope {
    pub(super) fn digest(&self) -> String {
        sha256(
            json!({
                "version": 1, "uplink": self.uplink, "gateway": self.gateway,
                "prefixes": self.prefixes,
            })
            .to_string(),
        )
    }
}

/// The one IPv4 uplink and every network this server reaches without it.
/// Returns nothing when the routing is too complex to prove.
pub(super) async fn route_scope() -> Option<RouteScope> {
    let read = async |args: &[&str]| -> Option<Value> {
        serde_json::from_slice(&output("/usr/sbin/ip", args).await.ok()?).ok()
    };
    let rules = read(&["-j", "-4", "rule", "show"]).await?;
    let routes = read(&["-j", "-4", "route", "show", "table", "all"]).await?;
    scope(&rules, &routes)
}

fn scope(rules: &Value, routes: &Value) -> Option<RouteScope> {
    let expected = [(0, "local"), (32766, "main"), (32767, "default")];
    let rules = rules.as_array()?;
    if rules.len() != expected.len()
        || !rules.iter().zip(expected).all(|(rule, (priority, table))| {
            rule["priority"] == priority
                && rule["table"] == table
                && rule["src"] == "all"
                && rule.as_object().is_some_and(|fields| fields.len() == 3)
        })
    {
        return None;
    }
    let mut uplink = None;
    let mut prefixes = Vec::new();
    for route in routes.as_array()? {
        let device = route["dev"].as_str().unwrap_or_default();
        if device.starts_with("ppv") {
            continue;
        }
        let destination = route["dst"].as_str()?;
        if destination == "default" {
            let gateway = route["gateway"].as_str()?;
            if uplink.is_some() || device.is_empty() || route.get("table").is_some() {
                return None;
            }
            uplink = Some((device.to_owned(), gateway.to_owned()));
        } else if destination.contains('/') {
            prefixes.push(destination.to_owned());
        } else {
            destination.parse::<std::net::Ipv4Addr>().ok()?;
            prefixes.push(format!("{destination}/32"));
        }
    }
    let (uplink, gateway) = uplink?;
    let address = routes.as_array()?.iter().find_map(|route| {
        (route["dev"] == uplink.as_str() && route["type"] == "local")
            .then(|| route["dst"].as_str().map(str::to_owned))?
    })?;
    prefixes.sort_unstable();
    prefixes.dedup();
    (prefixes.len() <= 512).then_some(RouteScope {
        uplink,
        address,
        gateway,
        prefixes,
    })
}

/// Internet access is a short kernel lease. It ends by itself if this worker stops.
pub(super) async fn renew_guard(operation: &Operation) -> Result<bool, Failure> {
    let plan = plan(operation)?;
    let guard = "/usr/local/sbin/paperplanes-datacenter-guard";
    let limit = Duration::from_secs(30);
    if operation.internet_profile == Some(true)
        && let Some(scope) = route_scope().await
        && plan["route_scope_sha256"] == scope.digest()
    {
        let mut args = vec!["open"];
        args.extend(scope.prefixes.iter().map(String::as_str));
        run(guard, &args, limit)
            .await
            .map_err(fail("firewall_conflict"))?;
        return Ok(true);
    }
    run(guard, &["close"], limit)
        .await
        .map_err(fail("firewall_conflict"))?;
    Ok(false)
}

/// Serve a certificate the owner renewed. The old one stays in use while the new files are not valid.
pub(super) async fn renew_certificate(operation: &Operation) -> Result<(), Failure> {
    if operation.wire() == Wire::V2 {
        certificate::load(operation, !operation.cutover_done).await?;
        // The proxy renews by itself. This only looks at the result.
        return certificate::observe(operation).await.map(drop);
    }
    if !Path::new(PROXY_STATE).exists() {
        return Ok(());
    }
    let loaded = Path::new(PROXY_STATE).join("certificate.sha256");
    let digest = prepare::certificate_digest().map_err(fail("tls_invalid"))?;
    if fs::read_to_string(&loaded).is_ok_and(|found| found == digest) {
        return Ok(());
    }
    prepare::verify_certificate(field(&plan(operation)?["data"], "hostname")?)
        .await
        .map_err(refused("tls_invalid"))?;
    run(
        "/usr/bin/systemctl",
        &["reload", UNITS[4]],
        Duration::from_secs(60),
    )
    .await
    .map_err(fail("https_unreachable"))?;
    fs::write(loaded, digest).map_err(fail("https_unreachable"))
}

/// A slow disk can miss its mount at boot, and systemd does not try again. A disk that was
/// mounted on this boot and then went away stays closed.
pub(super) async fn retry_boot_mount() {
    let state = output(
        "/usr/bin/systemctl",
        &["show", "--property=ActiveEnterTimestampMonotonic", UNITS[0]],
    )
    .await;
    if state.is_ok_and(|state| never_mounted(&state))
        && let Err(error) = host(&["start"]).await
    {
        tracing::warn!(%error, "the sandbox disk is still not mounted");
    }
}

fn never_mounted(state: &[u8]) -> bool {
    state.trim_ascii() == b"ActiveEnterTimestampMonotonic=0"
}

async fn configure_https(operation: &Operation, plan: &Value) -> Result<(), Failure> {
    let hostname = field(&plan["data"], "hostname")?;
    match operation.wire() {
        Wire::V1 => prepare::verify_certificate(hostname)
            .await
            .map_err(refused("tls_invalid"))?,
        Wire::V2 => certificate::check_started(operation).await.map(drop)?,
    }
    host(&["start"]).await.map_err(fail("https_unreachable"))?;
    let prep = Preparation::from_response(operation.wire(), &operation.prep)
        .map_err(refused("local_recovery_required"))?;
    let token = field(&prep.value, "probe_token")?;
    let expected = probe_digest(token, operation.plan_sha256.as_deref().unwrap_or_default());
    let resolve = format!("{hostname}:443:127.0.0.1");
    let url = format!("https://{hostname}/.well-known/paperplanes-install/{token}");
    let mut args = vec![
        "--fail",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--max-time",
        "20",
        "--retry",
        "5",
        "--retry-connrefused",
        "--resolve",
        &resolve,
    ];
    let roots = certificate::roots();
    if operation.wire() == Wire::V2 {
        args.extend(["--cacert", roots.to_str().unwrap_or_default()]);
    }
    args.push(&url);
    let body = output("/usr/bin/curl", &args)
        .await
        .map_err(fail("https_unreachable"))?;
    if body != expected.as_bytes() {
        return Err(denied("https_unreachable", "unexpected probe answer"));
    }
    Ok(())
}

struct Api {
    client: reqwest::Client,
    token: String,
}

impl Api {
    fn new() -> io::Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(90))
                .build()
                .map_err(io::Error::other)?,
            token: secret("runtime-admin")?,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        key: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> io::Result<(u16, Vec<u8>)> {
        let mut request = self
            .client
            .request(method, format!("{RUNTIME}{path}"))
            .bearer_auth(&self.token);
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            let kind = if path.contains("/files") {
                "application/octet-stream"
            } else {
                "application/json"
            };
            request = request.header("Content-Type", kind).body(body);
        }
        let response = request.send().await.map_err(io::Error::other)?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(io::Error::other)?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(invalid());
        }
        Ok((status, bytes.to_vec()))
    }

    async fn healthy(&self) -> io::Result<()> {
        for _ in 0..60 {
            if self
                .call(Method::GET, "/healthz", None, None)
                .await
                .is_ok_and(|(status, _)| status == 200)
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(io::Error::other("the runtime did not become healthy"))
    }

    async fn exec(&self, id: &str, argv: &[&str]) -> io::Result<Value> {
        let body = json!({"argv": argv}).to_string().into_bytes();
        let (status, bytes) = self
            .call(
                Method::POST,
                &format!("/v0/sandboxes/{id}/exec"),
                None,
                Some(body),
            )
            .await?;
        if status != 200 {
            return Err(io::Error::other(format!("exec returned {status}")));
        }
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    /// Sandboxes that still exist, including ones customers created.
    async fn active(&self) -> io::Result<u64> {
        let (status, bytes) = self.call(Method::GET, "/v0/sandboxes", None, None).await?;
        let value: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let items = value["items"]
            .as_array()
            .or_else(|| value["sandboxes"].as_array())
            .or_else(|| value.as_array())
            .filter(|_| status == 200)
            .ok_or_else(invalid)?;
        Ok(items.len() as u64)
    }
}

/// Create, use and delete one real sandbox. Returns false when only its
/// internet access failed, so setup can continue with the closed profile.
async fn canary(operation: &Operation, plan: &Value, pending: &Pending) -> Result<bool, Failure> {
    let failed = "canary_failed";
    let api = Api::new().map_err(fail(failed))?;
    api.healthy().await.map_err(fail(failed))?;
    renew_guard(operation).await?;
    // The first test sandbox uses the operation ID. An attempt that ended in a
    // confirmed deletion needs a new key, or the API would return the old sandbox.
    let key = match operation.canary_attempt {
        0 => operation.operation_id.clone(),
        attempt => format!("{}-{attempt}", operation.operation_id),
    };
    let body = json!({"profile_id": "agent"}).to_string().into_bytes();
    let (status, bytes) = api
        .call(Method::POST, "/v0/sandboxes", Some(&key), Some(body))
        .await
        .map_err(fail(failed))?;
    let created: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    let id = created["id"]
        .as_str()
        .or(created["sandbox_id"].as_str())
        .filter(|id| (200..300).contains(&status) && uuid::Uuid::parse_str(id).is_ok())
        .ok_or_else(|| denied(failed, &format!("create returned {status}")))?
        .to_owned();
    let checked = canary_checks(&api, &id, operation, pending).await;
    let path = format!("/v0/sandboxes/{id}");
    let (deleted, _) = api
        .call(Method::DELETE, &path, None, None)
        .await
        .map_err(fail(failed))?;
    if !(200..300).contains(&deleted) && deleted != 404 {
        return Err(denied(failed, &format!("delete returned {deleted}")));
    }
    let mut remaining = api.active().await.map_err(fail(failed))?;
    for _ in 0..30 {
        if remaining == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        remaining = api.active().await.map_err(fail(failed))?;
    }
    if remaining != 0 {
        return Err(denied(failed, "the test sandbox is still listed"));
    }
    update(|saved| saved.canary_attempt += 1).map_err(fail(failed))?;
    if !checked.map_err(fail(failed))? {
        return Ok(false);
    }
    let internet = operation.internet_profile == Some(true);
    let digest = if internet {
        "profiles_sha256"
    } else {
        "profiles_off_sha256"
    };
    let completion = json!({
        "schema": "paperplanes.datacenter-local-completion.v1",
        "operation_id": operation.operation_id,
        "account_id": plan["account_id"],
        "host_id": plan["host_id"],
        "managed_pilot_id": plan["managed_pilot_id"],
        "plan_sha256": operation.plan_sha256,
        "canary_id": operation.operation_id,
        "canary_deleted": true,
        "local_checks": "passed",
        "internet_enabled": internet,
        "profiles_sha256": plan[digest],
        "guard_sha256": plan["guard_sha256"],
    })
    .to_string();
    update(|saved| saved.completion = Some(completion)).map_err(fail(failed))?;
    Ok(true)
}

async fn canary_checks(
    api: &Api,
    id: &str,
    operation: &Operation,
    pending: &Pending,
) -> io::Result<bool> {
    let result = api.exec(id, &["uname", "-m"]).await?;
    if result["exit_code"] != 0 || !result.to_string().contains("x86_64") {
        return Err(io::Error::other("the test command failed"));
    }
    let path = format!("/v0/sandboxes/{id}/files?path=/root/paperplanes-check");
    let content = operation.operation_id.as_bytes().to_vec();
    let (written, _) = api
        .call(Method::PUT, &path, None, Some(content.clone()))
        .await?;
    let (read, returned) = api.call(Method::GET, &path, None, None).await?;
    if !(200..300).contains(&written) || read != 200 || returned != content {
        return Err(io::Error::other("the test file did not match"));
    }
    let internet = operation.internet_profile == Some(true);
    let origin = pending.console.origin().ascii_serialization();
    let fetch = async |target: &[&str]| {
        let mut argv = vec![
            "curl",
            "-ksS",
            "-o",
            "/dev/null",
            "--max-time",
            "10",
            "--noproxy",
            "*",
        ];
        argv.extend(target);
        Ok::<_, io::Error>(api.exec(id, &argv).await?["exit_code"] == 0)
    };
    // The proxy on this server answers on 443, so a blocked call proves the guard.
    let local = route_scope()
        .await
        .map(|scope| own_https(operation, &scope.address))
        .transpose()?;
    if let Some(local) = &local
        && fetch(&local.iter().map(String::as_str).collect::<Vec<_>>()).await?
    {
        if internet {
            return Ok(false);
        }
        return Err(io::Error::other("the guest reached this server"));
    }
    let reached = fetch(&[&origin]).await?;
    if reached && !internet {
        return Err(io::Error::other(
            "the guest reached the internet while it is off",
        ));
    }
    Ok(!internet || (reached && local.is_some()))
}

/// What a sandbox asks curl for to reach the proxy of this server.
fn own_https(operation: &Operation, address: &str) -> io::Result<Vec<String>> {
    if operation.wire() == Wire::V1 {
        return Ok(vec![format!("https://{address}/")]);
    }
    // This proxy refuses everyone who does not know its name, so a call without the name
    // would fail even with an open guard.
    let name = operation
        .plan
        .as_ref()
        .and_then(|plan| plan["data"]["hostname"].as_str())
        .ok_or_else(invalid)?;
    Ok(vec![
        "--resolve".into(),
        format!("{name}:443:{address}"),
        format!("https://{name}/"),
    ])
}

async fn enroll(operation: &Operation, plan: &Value, pending: &Pending) -> Result<(), Failure> {
    let failed = "enrollment_failed";
    let missing = || denied(failed, "saved credentials");
    let enrollment = operation.enrollment.as_ref().ok_or_else(missing)?;
    let keys = operation.keys.as_ref().ok_or_else(missing)?;
    install::clear_setup_leftovers(Path::new("/etc/pilot")).map_err(fail(failed))?;
    let directory = staged("enroll");
    private_directory(&directory).map_err(fail(failed))?;
    let mut bundle = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    for (name, bytes) in [
        ("pilot-client-ca.pem", field(enrollment, "client_ca_pem")?),
        ("pilot-client.pem", field(enrollment, "certificate_pem")?),
        ("pilot-client.key", keys.management_pem.as_str()),
    ] {
        bundle
            .start_file(name, zip::write::SimpleFileOptions::default())
            .map_err(|error| denied(failed, &error.to_string()))?;
        bundle.write_all(bytes.as_bytes()).map_err(fail(failed))?;
    }
    let bundle = bundle
        .finish()
        .map_err(|error| denied(failed, &error.to_string()))?
        .into_inner();
    let trust = super::decode(field(enrollment, "hosted_trust_bytes")?, 96 * 1024)
        .map_err(refused(failed))?;
    let authority = super::decode(&keys.authority_der, 4096).map_err(refused(failed))?;
    let file = |name: &str, bytes: &[u8]| -> Result<String, Failure> {
        let path = directory.join(name);
        put(&path, bytes).map_err(fail(failed))?;
        Ok(path.to_str().unwrap_or_default().to_owned())
    };
    let bundle = file("enrollment.zip", &bundle)?;
    let trust = file("hosted-enrollment.json", &trust)?;
    let authority = file("authority.der", &authority)?;
    let pin = pending
        .enrollment
        .as_ref()
        .and_then(|enrollment| enrollment.install_pin.as_deref())
        .and_then(|raw| pilot::strict_json(raw.as_bytes()))
        .ok_or_else(missing)?;
    let mut setup = command("/usr/local/bin/pilot");
    setup.args([
        "setup",
        "--bundle",
        &bundle,
        "--tokens-stdin",
        "--read-only",
        "--hosted-enrollment",
        &trust,
        "--hosted-enrollment-sha256",
        field(plan, "hosted_trust_sha256")?,
        "--hosted-authority-key",
        &authority,
        "--console-url",
        field(plan, "gateway_url")?,
        "--webauthn-origin",
        field(&pin, "console_origin")?,
        "--webauthn-rp-id",
        field(&pin, "rp_id")?,
    ]);
    if let Some(ca) = &pending.console_ca {
        setup.args(["--console-ca", &file("console-ca.pem", ca.as_bytes())?]);
    }
    let tokens = format!(
        "{}\n{}\n",
        secret("runtime-operate").map_err(fail(failed))?,
        secret("runtime-admin").map_err(fail(failed))?
    );
    let mut child = setup.stdin(Stdio::piped()).spawn().map_err(fail(failed))?;
    let mut stdin = child.stdin.take().ok_or_else(missing)?;
    stdin
        .write_all(tokens.as_bytes())
        .await
        .map_err(fail(failed))?;
    drop(stdin);
    let status = timeout(Duration::from_secs(180), child.wait())
        .await
        .map_err(|_| denied(failed, "pilot setup timed out"))?
        .map_err(fail(failed))?;
    if !status.success() {
        return Err(denied(failed, "pilot setup failed"));
    }
    let settings = file_sha256(Path::new("/etc/pilot/pilot.toml")).map_err(fail(failed))?;
    update(|saved| saved.pilot_settings_sha256 = Some(settings)).map_err(fail(failed))?;
    fs::remove_dir_all(&directory).map_err(fail(failed))
}

async fn inactive_unit() -> Option<&'static str> {
    for unit in UNITS {
        if output("/usr/bin/systemctl", &["is-active", unit])
            .await
            .is_err()
        {
            return Some(unit);
        }
    }
    None
}

/// Everything customer sandboxes depend on, checked on this boot.
pub(super) async fn open_admission(operation: &Operation) -> Result<bool, Failure> {
    let plan = plan(operation)?;
    let mounted = disk::mounted_as_approved(field(&plan["disk"], "filesystem_uuid")?)
        .await
        .unwrap_or(false);
    let failed = if mounted {
        inactive_unit().await
    } else {
        Some(UNITS[0])
    };
    let internet = match renew_guard(operation).await {
        Ok(internet) => internet,
        Err(error) => {
            close_admission();
            return Err(error);
        }
    };
    if let Some(unit) = failed {
        close_admission();
        let code = if unit.ends_with(".mount") {
            "disk_mount_failed"
        } else if unit.contains("proxy") {
            "https_unreachable"
        } else if unit.contains("guard") {
            "firewall_conflict"
        } else {
            "activation_pending"
        };
        return Err(denied(code, unit));
    }
    if operation.wire() == Wire::V2
        && let Err(error) = certificate::check(operation).await
    {
        // Running sandboxes go on. Only new ones wait for a good certificate.
        close_admission();
        return Err(error);
    }
    if fs::read(READY).ok().as_deref() != Some(operation.operation_id.as_bytes()) {
        // A removal may have been accepted while these checks ran. Then creates stay closed.
        let _lock = install::lock().map_err(fail("activation_pending"))?;
        if !still_ready(operation).map_err(fail("activation_pending"))? {
            return Err(denied("activation_pending", "the install is being removed"));
        }
        let write = || -> io::Result<()> {
            let mut temp = tempfile::NamedTempFile::new_in("/run")?;
            temp.write_all(operation.operation_id.as_bytes())?;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
            temp.persist(READY).map_err(|error| error.error)?;
            Ok(())
        };
        write().map_err(fail("activation_pending"))?;
    }
    Ok(internet)
}

/// Pilot refuses customer creates while this file is missing. It never survives a boot.
pub(super) fn close_admission() {
    let _ = fs::remove_file(READY);
}

/// Work that follows activation and does not have to finish before the first create.
pub(super) async fn finish_cutover(operation: &Operation) -> Result<(), Failure> {
    match operation.wire() {
        Wire::V1 => host(&["retire-probe"])
            .await
            .map_err(fail("activation_pending"))?,
        Wire::V2 => certificate::retire_probe(operation).await?,
    }
    run(
        "/usr/bin/systemctl",
        &["disable", "--now", "pilot-assess.service"],
        Duration::from_secs(60),
    )
    .await
    .map_err(fail("activation_pending"))
}

pub(super) async fn active_sandboxes() -> io::Result<u64> {
    let script = staged("source/install/datacenter-host.sh");
    if !script.try_exists()? {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let script = script.to_str().ok_or_else(invalid)?;
    let count = output("/usr/bin/bash", &[script, "sandboxes"]).await?;
    std::str::from_utf8(&count)
        .ok()
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(invalid)
}

/// Digest of everything this install recorded creating.
pub(super) fn footprint(operation: &Operation) -> io::Result<String> {
    let mut record = Vec::new();
    for name in ["runtime-ownership.json", "baseline.json"] {
        match File::open(staged(name)) {
            Ok(file) => {
                file.take(1024 * 1024).read_to_end(&mut record)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        record.push(0);
    }
    record.push(u8::from(operation.format_handoff_recorded));
    record.extend(operation.plan_sha256.as_deref().unwrap_or_default().bytes());
    Ok(sha256(record))
}

fn connected(uuid: &str) -> io::Result<bool> {
    Path::new("/dev/disk/by-uuid").join(uuid).try_exists()
}

/// A quick look. The full check can wait for the disk for more than a minute.
pub(super) fn disk_is_missing(operation: &Operation) -> bool {
    let uuid = operation
        .plan
        .as_ref()
        .and_then(|plan| plan["disk"]["filesystem_uuid"].as_str());
    uuid.is_some_and(|uuid| connected(uuid).is_ok_and(|connected| !connected))
}

/// A busy disk can need a minute for one flush. That is slow, not lost.
const DISK_ANSWERS: Duration = Duration::from_secs(300);

/// Whether the approved disk is missing, cannot be mounted, or fails to save a file.
pub(super) async fn disk_is_lost(operation: &Operation) -> io::Result<bool> {
    let uuid = operation
        .plan
        .as_ref()
        .and_then(|plan| plan["disk"]["filesystem_uuid"].as_str())
        .ok_or_else(invalid)?;
    if !disk::mounted_as_approved(uuid).await? {
        if !connected(uuid)? {
            return Ok(true);
        }
        let start = ["start", UNITS[0]];
        let _ = run("/usr/bin/systemctl", &start, DISK_ANSWERS).await;
        if !disk::mounted_as_approved(uuid).await? {
            return Ok(true);
        }
    }
    let save = r#"file="$(mktemp -p "$1" .check.XXXXXX)" && sync "$file" && rm -f "$file""#;
    let args = ["-c", save, "check", SANDBOXES];
    Ok(run("/usr/bin/bash", &args, DISK_ANSWERS).await.is_err())
}

/// What the drain does, without looking at the disk.
async fn stop_without_disk() -> Result<(), Failure> {
    let unconfirmed = "cleanup_unconfirmed";
    for unit in UNITS.iter().skip(2).rev() {
        // A unit that setup never reached cannot be stopped, and does not have to be.
        let _ = output("/usr/bin/systemctl", &["stop", unit]).await;
        if output("/usr/bin/systemctl", &["is-active", unit])
            .await
            .is_ok()
        {
            return Err(denied(unconfirmed, unit));
        }
    }
    for _ in 0..20 {
        match fs::read_to_string("/sys/fs/cgroup/paperplanes-vms/cgroup.events") {
            Ok(events) if events.lines().any(|line| line == "populated 0") => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            _ => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
    Err(denied(unconfirmed, "a virtual machine is still running"))
}

/// Sandbox folders whose own record cannot be read. The runtime never deletes these.
pub(super) fn damaged_sandboxes() -> Vec<PathBuf> {
    let list = |folder: PathBuf| {
        let entries = fs::read_dir(folder).into_iter().flatten().flatten();
        entries.map(|entry| entry.path()).collect::<Vec<_>>()
    };
    [SANDBOXES, "/var/lib/paperplanes/node"]
        .into_iter()
        .flat_map(|root| list(Path::new(root).join("jails")))
        .flat_map(list)
        .filter(|jail| {
            fs::read(jail.join("vm.json"))
                .ok()
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
                .is_none_or(|record| !record["owner"].is_string())
        })
        .collect()
}

pub(super) async fn removal_step(operation: &Operation) -> Result<(Phase, Step), Failure> {
    let unconfirmed = "cleanup_unconfirmed";
    let unpacked = staged("source").try_exists().map_err(fail(unconfirmed))?
        && staged("baseline.json")
            .try_exists()
            .map_err(fail(unconfirmed))?;
    Ok(match operation.step {
        Step::Drain => {
            close_admission();
            if unpacked
                && operation.disk_lost
                && disk_is_lost(operation).await.map_err(fail(unconfirmed))?
            {
                stop_without_disk().await?;
                // Nothing on the disk is touched, so its files are still there if it comes back.
                return Ok((Phase::Removing, Step::RemoveRuntime));
            }
            if unpacked {
                let uuid = field(&plan(operation)?["disk"], "filesystem_uuid")?;
                let (code, _) = host_answer(&["drain", uuid])
                    .await
                    .map_err(fail(unconfirmed))?;
                if code == Some(4) {
                    return Err(denied("disk_mount_failed", "cannot look for sandboxes"));
                }
                if code != Some(0) {
                    let count = active_sandboxes().await.map_err(fail(unconfirmed))?;
                    update(|saved| saved.active_sandboxes = Some(count))
                        .map_err(fail(unconfirmed))?;
                    // Without a record it is a leftover, which the restarted runtime clears itself.
                    let code = if count > 0 && disk_is_lost(operation).await.unwrap_or(false) {
                        // Nobody can delete a sandbox whose disk is gone.
                        "disk_mount_failed"
                    } else if count > 0 {
                        "workloads_active"
                    } else {
                        unconfirmed
                    };
                    return Err(denied(code, &format!("{count} sandboxes")));
                }
            }
            (Phase::Removing, Step::ClearDisk)
        }
        // Saved on its own, before the units that find and mount the disk are deleted.
        Step::ClearDisk => {
            // The disk can also break after the drain. Then it is left alone in the same way.
            if unpacked
                && operation.disk_lost
                && disk_is_lost(operation).await.map_err(fail(unconfirmed))?
            {
                stop_without_disk().await?;
            } else if unpacked {
                let uuid = field(&plan(operation)?["disk"], "filesystem_uuid")?;
                host(&["clear-disk", uuid])
                    .await
                    .map_err(fail("disk_mount_failed"))?;
            }
            (Phase::Removing, Step::RemoveRuntime)
        }
        Step::RemoveRuntime => {
            install::take_back_file(Path::new(POLICY), POLICY_BODY).map_err(fail(unconfirmed))?;
            if unpacked {
                host_keeps("remove-runtime")
                    .await
                    .map_err(fail(unconfirmed))?;
            }
            if operation.wire() == Wire::V2 {
                let kept = certificate::remove(operation).await;
                kept.and_then(remember_kept).map_err(fail(unconfirmed))?;
            }
            (Phase::Removing, Step::HandBackDisk)
        }
        Step::HandBackDisk => {
            if unpacked {
                host_keeps("hand-back-disk")
                    .await
                    .map_err(fail(unconfirmed))?;
            }
            if operation.reports_itself() {
                remove_managed_pilot(operation).await?;
            }
            (Phase::Removing, Step::ClearFiles)
        }
        // The scripts above are part of what this deletes, so it must not run them again.
        Step::ClearFiles => {
            let _lock = install::lock().map_err(fail(unconfirmed))?;
            install::clear_install_files().map_err(fail(unconfirmed))?;
            (Phase::Removed, Step::Complete)
        }
        _ => return Err(denied(unconfirmed, "unexpected step")),
    })
}

/// Remove the connection that setup created, once it is no longer needed for reporting.
pub(super) async fn remove_managed_pilot(operation: &Operation) -> Result<(), Failure> {
    delete_managed_pilot(operation)
        .and_then(remember_kept)
        .map_err(fail("cleanup_unconfirmed"))
}

/// Returns the files that stay. Doing it again after an interruption is safe.
pub(super) fn delete_managed_pilot(operation: &Operation) -> io::Result<Vec<String>> {
    let owner = operation
        .plan
        .as_ref()
        .and_then(|plan| plan["managed_pilot_id"].as_str())
        .unwrap_or_default();
    let settings = operation.pilot_settings_sha256.as_deref();
    install::remove_managed_pilot(owner, settings, &operation.kept)
}

pub(super) fn log(failure: &Failure, step: &Value) {
    tracing::warn!(code = failure.code, detail = %failure.detail, %step, "data center install step stopped");
}

pub(super) fn encode_completion(completion: &str) -> (String, String) {
    (URL_SAFE_NO_PAD.encode(completion), sha256(completion))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_sleep_only_where_the_runtime_installer_can() {
        let installer = "case \"$1\" in\n  --managed-staging) ;;\n  --sleep-enabled) ;;\nesac\n";
        assert_eq!(sleep_option(installer), Some("--sleep-enabled"));
        assert_eq!(
            sleep_option(&installer.replace("--sleep-enabled", "")),
            None
        );
    }

    fn rules() -> Value {
        json!([
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ])
    }

    fn routes() -> Value {
        json!([
            {"dst": "default", "gateway": "10.0.0.1", "dev": "eth0"},
            {"dst": "10.0.0.0/24", "dev": "eth0"},
            {"dst": "192.0.32.0/20", "gateway": "10.0.0.9", "dev": "eth0"},
            {"dst": "172.31.0.0/30", "dev": "ppv1"},
            {"type": "local", "dst": "10.0.0.5", "dev": "eth0", "table": "local"},
        ])
    }

    #[test]
    fn route_scope_lists_public_networks_and_ignores_guest_links() {
        let scope = scope(&rules(), &routes()).unwrap();
        assert_eq!(
            scope.prefixes,
            ["10.0.0.0/24", "10.0.0.5/32", "192.0.32.0/20"]
        );
        assert_eq!(scope.address, "10.0.0.5");
        let mut changed = routes();
        changed[2]["dst"] = json!("192.0.48.0/20");
        assert_ne!(
            scope.digest(),
            super::scope(&rules(), &changed).unwrap().digest()
        );
    }

    #[test]
    fn unproven_routing_has_no_scope() {
        let mut second = routes();
        second
            .as_array_mut()
            .unwrap()
            .push(json!({"dst": "default", "gateway": "10.1.0.1", "dev": "eth1"}));
        assert!(scope(&rules(), &second).is_none());
        let mut policy = rules();
        policy
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"priority": 100, "src": "10.9.0.0", "table": "7"}));
        assert!(scope(&policy, &routes()).is_none());
        assert!(scope(&rules(), &json!([])).is_none());
    }

    #[test]
    fn a_plan_paused_for_a_day_cannot_reach_the_disk() {
        let plan = json!({"issued_at_ms": 1_000});
        assert!(!too_old(&plan, 1_000 + PLAN_AGE_MS));
        assert!(too_old(&plan, 1_001 + PLAN_AGE_MS));
        assert!(too_old(&json!({}), 1_000));
    }

    #[test]
    fn only_a_mount_that_never_worked_on_this_boot_is_retried() {
        assert!(never_mounted(b"ActiveEnterTimestampMonotonic=0\n"));
        assert!(!never_mounted(b"ActiveEnterTimestampMonotonic=8123456\n"));
        assert!(!never_mounted(b""));
    }

    #[test]
    fn release_names_cannot_leave_the_cache() {
        assert!(plain_name("rootfs.ext4.zst"));
        for name in ["../x", ".hidden", "a/b", "", "a b"] {
            assert!(!plain_name(name));
        }
    }
}
