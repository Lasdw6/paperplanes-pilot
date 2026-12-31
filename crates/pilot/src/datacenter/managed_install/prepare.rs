use super::{
    PREP_BYTES, Preparation, REPORT_BYTES, Wire, disk,
    endpoint::{self, Managed},
    sha256,
    worker::Refusal,
};
use crate::{
    assessment,
    datacenter::{Enrollment, Pending, install, invalid, is_fresh_report, unprivileged_probe},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot::strict_json;
use pilot_proto::{ErrorCode, unix_ms};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519, PublicKeyData};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::MetadataExt, path::Path, time::Duration};
use tokio::{io::AsyncReadExt, net::UnixStream, time::timeout};
use uuid::Uuid;

const FIREWALL_RULES: &str = "firewall_rules";
const CATALOGS: &str = "/etc/paperplanes/datacenter-install-catalogs";
const UBUNTU_SOURCES: &str = "/etc/apt/sources.list.d/ubuntu.sources";
pub(super) const APT_OPTIONS: &[&str] = &[
    "-o",
    "Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources",
    "-o",
    "Dir::Etc::sourceparts=-",
    "-o",
    "APT::Get::AllowUnauthenticated=false",
    "-o",
    "Acquire::AllowInsecureRepositories=false",
    // A new server has old package indexes or none. Keep our own current copy,
    // so planning never changes the indexes the owner's tools use.
    "-o",
    "Dir::State::lists=/var/lib/pilot-assess-install/apt/lists",
    "-o",
    "Dir::Cache=/var/lib/pilot-assess-install/apt/cache",
    "-o",
    "APT::Sandbox::User=root",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    pilot: Value,
    runtime: Value,
    profiles_sha256: String,
    profiles_off_sha256: String,
    profiles_bytes: String,
    profiles_off_bytes: String,
    runtime_reserve_bytes: String,
    guard_sha256: String,
    proxy_sha256: String,
    /// Only a catalog with this section can give a server a Paperplanes address.
    #[serde(default)]
    managed_address: Option<ManagedAddress>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedAddress {
    caddy: Value,
    ca_directory: String,
    /// The roots that certificates of this CA lead to.
    ca_root_pem: String,
}

const PUBLIC_CA: &str = "https://acme-v02.api.letsencrypt.org/directory";
const STAGING_CA: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// ISRG Root X1 and X2, the SHA-256 of each whole certificate.
const PUBLIC_ROOTS: [&str; 2] = [
    "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
    "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",
];

impl ManagedAddress {
    /// Let's Encrypt, its staging system or a private test CA, each with the right roots. Wrong
    /// roots would only show after an order, which counts against the limits of the CA.
    fn allowed(&self) -> bool {
        let Ok(roots) = CertificateDer::pem_slice_iter(self.ca_root_pem.as_bytes())
            .map(|root| root.map(|root| sha256(root.as_ref())))
            .collect::<Result<Vec<_>, _>>()
        else {
            return false;
        };
        let public = |root: &String| PUBLIC_ROOTS.contains(&root.as_str());
        match self.ca_directory.as_str() {
            PUBLIC_CA => {
                roots.iter().any(|root| root == PUBLIC_ROOTS[0]) && roots.iter().all(public)
            }
            // Its own address has a public certificate. Those that it issues have test roots.
            STAGING_CA => {
                roots.iter().any(|root| root == PUBLIC_ROOTS[0]) && !roots.iter().all(public)
            }
            other => {
                !roots.is_empty()
                    && url::Url::parse(other).is_ok_and(|url| {
                        url.scheme() == "https"
                            && url.host_str().is_some_and(|host| {
                                !host.trim_end_matches('.').ends_with("letsencrypt.org")
                            })
                    })
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Keys {
    pub(super) management_pem: String,
    pub(super) authority_der: String,
}

pub(super) async fn collect(
    wire: Wire,
    input: &Value,
    pending: &Pending,
    enrollment: &Enrollment,
    assessment_spki: &[u8],
) -> Result<(Value, Keys, Option<Managed>), Refusal> {
    let digest = input["catalog_sha256"]
        .as_str()
        .ok_or(ErrorCode::InvalidParams)?;
    let catalog = read_catalog(digest)?;
    let address = match wire {
        Wire::V1 => None,
        Wire::V2 => Some(
            catalog
                .managed_address
                .as_ref()
                .filter(|address| address.allowed())
                .ok_or(ErrorCode::UnsupportedOp)?,
        ),
    };
    let collector = timeout(Duration::from_secs(63), local_report())
        .await
        .map_err(|_| ErrorCode::DeadlineExceeded)?
        .map_err(stopped("assessment", ErrorCode::ResultUnavailable))?;
    let raw = unprivileged_probe(collector, &pending.console, pending.console_ca.as_deref())
        .await
        .map_err(stopped("network check", ErrorCode::ResultUnavailable))?;
    if raw.get().len() > REPORT_BYTES {
        return Err(ErrorCode::ResultUnavailable.into());
    }
    let report = super::report_json(raw.get().as_bytes()).ok_or(ErrorCode::ResultUnavailable)?;
    let same = |stage| move |code: ErrorCode| stopped(stage, code)(code);
    if let Err(code) = verify_host(&report) {
        // Without an empty disk this check already fails. The disks may tell the owner more.
        if only_disks_refused(&report) {
            disk::explain(&report, &pending.label_key).await?;
        }
        if only_firewall_refused(&report) {
            return Err(Refusal::new(same("firewall")(code), FIREWALL_RULES));
        }
        return Err(same("host")(code).into());
    }
    verify_reserved_paths(Path::new("/")).map_err(same("existing paths and ports"))?;
    if wire == Wire::V2 && !super::certificate::paths_are_free() {
        return Err(ErrorCode::RuntimeConflict.into());
    }
    if wire == Wire::V1 {
        verify_tls_paths().map_err(same("certificate files"))?;
    }
    let mut disks = disk::eligible(&report, &pending.label_key).await?;
    let hardware_cap = report["capacity"]["agent"]["fits"]
        .as_u64()
        .filter(|count| *count > 0)
        .ok_or(ErrorCode::RuntimeConflict)
        .map_err(same("capacity"))?
        .min(65_535);
    let reserve = catalog
        .runtime_reserve_bytes
        .parse()
        .map_err(|_| ErrorCode::InvalidParams)?;
    disk_limits(&mut disks, hardware_cap, reserve)?;
    if disks.is_empty() {
        return Err(same("no usable disk")(ErrorCode::RuntimeConflict).into());
    }
    let packages = package_plan(wire).await.map_err(same("package plan"))?;
    let (keys, csr, authority, managed_spki) = pending_keys()?;
    let report_id = Uuid::new_v4().to_string();
    let mut probe = [0; 32];
    SystemRandom::new()
        .fill(&mut probe)
        .map_err(|_| ErrorCode::Internal)?;
    let mut prep = json!({
        "schema": "paperplanes.datacenter-install-prep.v1",
        "operation_id": input["operation_id"],
        "account_id": enrollment.account_id,
        "assessment_id": enrollment.pilot_id,
        "assessment_spki_sha256": sha256(assessment_spki),
        "report_id": report_id,
        "report_sha256": sha256(raw.get()),
        "catalog_sha256": digest,
        "data_mode": input["data_mode"],
        "disks": disks,
        "firewall": "compatible",
        "packages": packages,
        "pilot": catalog.pilot,
        "runtime": catalog.runtime,
        "profiles_sha256": catalog.profiles_sha256,
        "profiles_off_sha256": catalog.profiles_off_sha256,
        "profiles_bytes": catalog.profiles_bytes,
        "profiles_off_bytes": catalog.profiles_off_bytes,
        "max_sandboxes": hardware_cap,
        "runtime_reserve_bytes": catalog.runtime_reserve_bytes,
        "csr_spki_sha256": managed_spki,
        "authority_pubkey": authority,
        "guard_sha256": catalog.guard_sha256,
        "proxy_sha256": catalog.proxy_sha256,
        "route_scope_sha256": super::executor::route_scope().await.map(|scope| scope.digest()),
        "probe_token": hex::encode(probe),
    });
    let managed = if let Some(address) = address {
        let (keys, proof_spki, account_spki) = endpoint::Keys::generate()?;
        prep["schema"] = json!("paperplanes.datacenter-install-prep.v2");
        prep["hostname"] = input["hostname"].clone();
        prep["addresses"] = input["addresses"].clone();
        prep["ca_directory"] = json!(address.ca_directory);
        prep["caddy"] = address.caddy.clone();
        prep["tls_proof_spki_sha256"] = json!(proof_spki);
        prep["acme_account_spki_sha256"] = json!(account_spki);
        Some(Managed::new(keys, address.ca_root_pem.clone()))
    } else {
        prep["certificate_files_ready"] = json!(true);
        None
    };
    let bytes = serde_json::to_vec(&prep).map_err(|_| ErrorCode::Internal)?;
    if bytes.len() > PREP_BYTES {
        return Err(ErrorCode::ResultUnavailable.into());
    }
    let response = json!({
        "phase": "prepared",
        "report_id": report_id,
        "report_bytes": URL_SAFE_NO_PAD.encode(raw.get()),
        "prep_bytes": URL_SAFE_NO_PAD.encode(bytes),
        "csr_pem": csr,
        "authority_pubkey": authority,
    });
    Preparation::from_response(wire, &response)?;
    Ok((response, keys, managed))
}

/// The Console gets a short code. The reason stays in this server's journal.
fn stopped<E: std::fmt::Debug>(
    stage: &'static str,
    code: ErrorCode,
) -> impl FnOnce(E) -> ErrorCode {
    move |error| {
        tracing::warn!(stage, ?error, "data center preparation stopped");
        code
    }
}

/// Fetch current indexes. APT checks them against the pinned Ubuntu keyring.
async fn update_indexes() -> std::io::Result<()> {
    let private = Path::new("/var/lib/pilot-assess-install/apt");
    // APT never flushes its indexes, and does not fetch one again that has the right name and
    // date. After a power cut they can be empty for good, so each boot starts with new ones.
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let owner = private.join("boot_id");
    if fs::read_to_string(&owner).ok().as_deref() != Some(&boot) {
        if private.try_exists()? {
            fs::remove_dir_all(private)?;
        }
        fs::create_dir_all(private)?;
        fs::write(&owner, &boot)?;
    }
    for name in ["lists/partial", "cache/archives/partial"] {
        fs::create_dir_all(private.join(name))?;
    }
    // The owner's settings, such as a proxy, still apply. Their update hooks do
    // not, because they would record these private indexes as the server's own.
    let parts = private.join("conf.d");
    if parts.try_exists()? {
        fs::remove_dir_all(&parts)?;
    }
    fs::create_dir(&parts)?;
    for entry in fs::read_dir("/etc/apt/apt.conf.d")? {
        let entry = entry?;
        if entry.path().is_file() {
            fs::copy(entry.path(), parts.join(entry.file_name()))?;
        }
    }
    fs::write(
        parts.join("zz-paperplanes.conf"),
        "#clear APT::Update::Pre-Invoke;\n#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n",
    )?;
    let config = private.join("apt.conf");
    fs::write(&config, format!("Dir::Etc::Parts {parts:?};\n"))?;
    let mut command = tokio::process::Command::new("/usr/bin/apt-get");
    command
        .args(APT_OPTIONS)
        .args(["-qq", "-o", "APT::Update::Error-Mode=any", "update"])
        .env_clear()
        .env("APT_CONFIG", &config)
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let status = timeout(Duration::from_secs(40), command.status()).await??;
    if !status.success() {
        return Err(std::io::Error::other("apt-get update failed"));
    }
    Ok(())
}

async fn local_report() -> std::io::Result<Value> {
    let requested = unix_ms();
    let mut socket = UnixStream::connect(install::SOCKET).await?;
    let mut complete = [0];
    socket.read_exact(&mut complete).await?;
    if complete != [1] {
        return Err(invalid());
    }
    let raw = assessment::read(
        install::config_path("collector.json"),
        assessment::REPORT_BYTES,
    )?;
    let value = super::report_json(raw.as_bytes()).ok_or_else(invalid)?;
    if !is_fresh_report(&value, requested) {
        return Err(invalid());
    }
    Ok(value)
}

fn read_catalog(digest: &str) -> Result<Catalog, ErrorCode> {
    if !super::is_sha256(digest) {
        return Err(ErrorCode::InvalidParams);
    }
    let directory = Path::new(CATALOGS);
    let canonical = directory
        .canonicalize()
        .map_err(|_| ErrorCode::RuntimeUnavailable)?;
    if canonical != directory {
        return Err(ErrorCode::Forbidden);
    }
    let path = directory.join(format!("{digest}.json"));
    let metadata = fs::symlink_metadata(&path).map_err(|_| ErrorCode::RuntimeUnavailable)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(ErrorCode::Forbidden);
    }
    let raw = assessment::read(path, PREP_BYTES).map_err(|_| ErrorCode::ResultUnavailable)?;
    if sha256(&raw) != digest {
        return Err(ErrorCode::ApprovalInvalid);
    }
    parse_catalog(&raw)
}

fn parse_catalog(raw: &str) -> Result<Catalog, ErrorCode> {
    let value = strict_json(raw.as_bytes()).ok_or(ErrorCode::InvalidParams)?;
    let catalog: Catalog = serde_json::from_value(value).map_err(|_| ErrorCode::InvalidParams)?;
    // A catalog belongs to one Pilot release. For any other Pilot there is none.
    if catalog.pilot["tag"] != concat!("v", env!("CARGO_PKG_VERSION")) {
        tracing::warn!(tag = %catalog.pilot["tag"], "the install catalog is for another Pilot release");
        return Err(ErrorCode::RuntimeUnavailable);
    }
    Ok(catalog)
}

/// Whether a release catalog on this server offers a Paperplanes address. None does yet.
pub(in crate::datacenter) fn managed_address_available() -> bool {
    let Ok(entries) = fs::read_dir(CATALOGS) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        name.to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|digest| read_catalog(digest).ok())
            .and_then(|catalog| catalog.managed_address)
            .is_some_and(|address| address.allowed())
    })
}

const CERT_CHAIN: &str = "/etc/paperplanes/datacenter-tls/fullchain.pem";
const CERT_KEY: &str = "/etc/paperplanes/datacenter-tls/privkey.pem";

fn verify_tls_paths() -> Result<(), ErrorCode> {
    for (path, forbidden_permissions) in [(CERT_CHAIN, 0o022), (CERT_KEY, 0o077)] {
        let meta = fs::symlink_metadata(path).map_err(|_| ErrorCode::RuntimeConflict)?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & forbidden_permissions != 0
            || meta.len() > 64 * 1024
            || Path::new(path)
                .canonicalize()
                .map_err(|_| ErrorCode::RuntimeConflict)?
                != Path::new(path)
        {
            return Err(ErrorCode::RuntimeConflict);
        }
    }
    Ok(())
}

/// Changes when the owner renews the certificate or its key.
pub(super) fn certificate_digest() -> std::io::Result<String> {
    let mut files = fs::read(CERT_CHAIN)?;
    files.push(0);
    files.extend(fs::read(CERT_KEY)?);
    Ok(sha256(files))
}

pub(super) async fn verify_certificate(hostname: &str) -> Result<(), ErrorCode> {
    verify_tls_paths()?;
    let san = openssl(&[
        "x509",
        "-in",
        CERT_CHAIN,
        "-noout",
        "-ext",
        "subjectAltName",
    ])
    .await?;
    if !std::str::from_utf8(&san).is_ok_and(|text| text.contains("DNS:")) {
        return Err(ErrorCode::ApprovalInvalid);
    }
    openssl(&[
        "verify",
        "-purpose",
        "sslserver",
        "-verify_hostname",
        hostname,
        "-untrusted",
        CERT_CHAIN,
        CERT_CHAIN,
    ])
    .await?;
    openssl(&["x509", "-in", CERT_CHAIN, "-noout", "-checkend", "240"]).await?;
    let certificate_key = openssl(&["x509", "-in", CERT_CHAIN, "-noout", "-pubkey"]).await?;
    let local_key = openssl(&["pkey", "-in", CERT_KEY, "-passin", "pass:", "-pubout"]).await?;
    if local_key != certificate_key {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(())
}

async fn openssl(args: &[&str]) -> Result<Vec<u8>, ErrorCode> {
    let (success, data) = assessment::tool("/usr/bin/openssl", args)
        .await
        .map_err(|_| ErrorCode::ResultUnavailable)?;
    if !success {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(data)
}

fn disk_limits(disks: &mut Vec<Value>, hardware_cap: u64, reserve: u64) -> Result<(), ErrorCode> {
    const MIB: u64 = 1024 * 1024;
    const AGENT_CHARGE: u64 = 2 * (4096 + 4) * MIB;
    for disk in disks.iter_mut() {
        let size = super::decimal(&disk["size_bytes"])? / MIB;
        let usable = size.saturating_sub(size.div_ceil(100) + 64) * MIB;
        let slots = hardware_cap.min(usable.saturating_sub(reserve) / AGENT_CHARGE);
        disk["usable_capacity_bytes"] = json!(usable.to_string());
        disk["max_sandboxes"] = json!(slots);
    }
    disks.retain(|disk| {
        disk["max_sandboxes"]
            .as_u64()
            .is_some_and(|slots| slots > 0)
    });
    Ok(())
}

fn verify_reserved_paths(root: &Path) -> Result<(), ErrorCode> {
    for path in [
        "/usr/local/bin/paperplanes",
        "/usr/local/bin/firecracker",
        "/usr/local/bin/jailer",
        "/var/lib/paperplanes",
        "/var/lib/paperplanes-sandboxes",
        "/etc/systemd/system/paperplanes-server.service",
        "/etc/systemd/system/paperplanes-node.service",
        "/etc/systemd/system/paperplanes-node.socket",
        "/etc/systemd/system/pilot.service",
        "/etc/systemd/system/paperplanes-datacenter-disk.service",
        "/etc/systemd/system/paperplanes-datacenter-guard.service",
        "/etc/systemd/system/paperplanes-datacenter-proxy.service",
        "/etc/systemd/system/paperplanes-node.service.d",
        "/etc/systemd/system/paperplanes-server.service.d",
        "/etc/systemd/system/var-lib-paperplanes\\x2dsandboxes.mount",
        "/etc/tmpfiles.d/paperplanes.conf",
        "/usr/local/sbin/paperplanes-datacenter-guard",
    ] {
        match fs::symlink_metadata(root.join(&path[1..])) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(reserved(path)),
        }
    }
    foreign_settings(&root.join("etc/paperplanes"))?;
    let kept = kept_pilot_files(&root.join("etc/pilot")).map_err(|_| reserved("/etc/pilot"))?;
    if !kept.is_empty() {
        return Err(reserved(kept));
    }
    for table in ["proc/net/tcp", "proc/net/tcp6"].map(|table| root.join(table)) {
        // The second one is missing when the kernel has IPv6 turned off.
        if !table.exists() {
            continue;
        }
        let raw = assessment::read(table, 256 * 1024).map_err(|_| ErrorCode::ResultUnavailable)?;
        if serves_reserved_port(&raw).ok_or(ErrorCode::ResultUnavailable)? {
            return Err(ErrorCode::RuntimeConflict);
        }
    }
    Ok(())
}

fn reserved(path: impl std::fmt::Debug) -> ErrorCode {
    tracing::warn!(
        ?path,
        "Setup cannot start because these files are in its way. If an earlier removal kept them, \
         move or delete them, then check the server again."
    );
    ErrorCode::RuntimeConflict
}

/// Files an earlier removal kept. Setup would only fail on them after the disk was formatted.
fn kept_pilot_files(directory: &Path) -> std::io::Result<Vec<String>> {
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut kept = entries
        .map(|entry| Ok(entry?.path().display().to_string()))
        .collect::<std::io::Result<Vec<_>>>()?;
    kept.sort_unstable();
    Ok(kept)
}

/// A settings file that an earlier removal kept would stop setup after the disk was formatted.
fn foreign_settings(directory: &Path) -> Result<(), ErrorCode> {
    for entry in fs::read_dir(directory).map_err(|_| ErrorCode::RuntimeConflict)? {
        let entry = entry.map_err(|_| ErrorCode::ResultUnavailable)?;
        if entry.file_name() != "datacenter-tls"
            && entry.file_name() != "datacenter-install-catalogs"
        {
            return Err(reserved(entry.path()));
        }
    }
    Ok(())
}

/// Reads /proc/net/tcp. Closing connections on these ports outlive a removal by a minute.
fn serves_reserved_port(table: &str) -> Option<bool> {
    const LISTEN: &str = "0A";
    for line in table.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (_, port) = fields.next()?.rsplit_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        if fields.nth(1)? == LISTEN && matches!(port, 443 | 8080 | 8081 | 8082) {
            return Some(true);
        }
    }
    Some(false)
}

fn verify_host(report: &Value) -> Result<(), ErrorCode> {
    if report["verdict"]["result"] != "ready"
        || report["complete"] != true
        || report["inventory_partial"] != false
        || !report["existing"].as_array().is_some_and(Vec::is_empty)
        || report["network"]["firewall"] != "none"
        || report["network"]["ip_forward"] != false
        || report["network"]["transit_range_conflict"] != false
    {
        return Err(ErrorCode::RuntimeConflict);
    }
    Ok(())
}

/// Whether this server could be set up if it had no firewall of its own.
fn only_firewall_refused(report: &Value) -> bool {
    let mut open = report.clone();
    open["network"]["firewall"] = json!("none");
    let found = report["network"]["firewall"].as_str();
    found.is_some_and(|firewall| firewall != "none") && verify_host(&open).is_ok()
}

/// Whether the check of this server found nothing wrong except that it has no usable disk.
fn only_disks_refused(report: &Value) -> bool {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let refused: Vec<_> = list(&report["checks"])
        .iter()
        .filter(|check| check["result"] == "block" || check["result"] == "unknown")
        .map(|check| check["id"].clone())
        .collect();
    // Without a disk the capacity is unknown as well.
    refused.contains(&json!("sandbox_disk"))
        && refused
            .iter()
            .all(|id| id == "sandbox_disk" || id == "hardware_capacity")
        && list(&report["errors"])
            .iter()
            .all(|error| error["area"] == "disk")
        && report["existing"].as_array().is_some_and(Vec::is_empty)
        && report["network"]["firewall"] == "none"
        && report["network"]["ip_forward"] == false
}

fn pending_keys() -> Result<(Keys, String, String, String), ErrorCode> {
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| ErrorCode::Internal)?;
    let csr = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| ErrorCode::Internal)?
        .serialize_request(&key)
        .map_err(|_| ErrorCode::Internal)?
        .pem()
        .map_err(|_| ErrorCode::Internal)?;
    let authority =
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| ErrorCode::Internal)?;
    let authority_public =
        Ed25519KeyPair::from_pkcs8(authority.as_ref()).map_err(|_| ErrorCode::Internal)?;
    Ok((
        Keys {
            management_pem: key.serialize_pem(),
            authority_der: URL_SAFE_NO_PAD.encode(authority.as_ref()),
        },
        csr,
        hex::encode(authority_public.public_key().as_ref()),
        sha256(key.subject_public_key_info()),
    ))
}

pub(super) fn verify_managed_credentials(
    input: &Value,
    keys: &Keys,
    plan: &Value,
    pending: &Pending,
) -> Result<(), ErrorCode> {
    verify_pending_keys(keys, plan)?;
    let identity = pilot_proto::Identity {
        account_id: super::text(&plan["account_id"])?.to_owned(),
        pilot_id: super::text(&plan["managed_pilot_id"])?.to_owned(),
    };
    let ca = pending
        .console_ca
        .as_deref()
        .map(install::private_pem)
        .transpose()
        .map_err(|_| ErrorCode::Internal)?;
    let bundle = &input["enrollment"];
    let cert = install::private_pem(super::text(&bundle["certificate_pem"])?)
        .map_err(|_| ErrorCode::Internal)?;
    let key = install::private_pem(&keys.management_pem).map_err(|_| ErrorCode::Internal)?;
    let client_ca = install::private_pem(super::text(&bundle["client_ca_pem"])?)
        .map_err(|_| ErrorCode::Internal)?;
    let temporary = tempfile::tempdir().map_err(|_| ErrorCode::Internal)?;
    pilot_link::Renewal::load(
        ca.as_ref().map(|file| file.1.as_path()),
        &cert.1,
        &key.1,
        &client_ca.1,
        &temporary.path().join("renewed.pem"),
        &identity,
    )
    .map_err(|_| ErrorCode::ApprovalInvalid)?;
    Ok(())
}

fn verify_pending_keys(keys: &Keys, plan: &Value) -> Result<(), ErrorCode> {
    let management =
        KeyPair::from_pem(&keys.management_pem).map_err(|_| ErrorCode::ApprovalInvalid)?;
    let authority = super::decode(&keys.authority_der, 4096)?;
    let authority =
        Ed25519KeyPair::from_pkcs8(&authority).map_err(|_| ErrorCode::ApprovalInvalid)?;
    if plan["csr_spki_sha256"] != sha256(management.subject_public_key_info())
        || plan["authority_pubkey"] != hex::encode(authority.public_key().as_ref())
    {
        return Err(ErrorCode::ApprovalInvalid);
    }
    Ok(())
}

pub(super) async fn package_plan(wire: Wire) -> Result<Vec<Value>, ErrorCode> {
    let metadata = fs::symlink_metadata(UBUNTU_SOURCES).map_err(|_| ErrorCode::RuntimeConflict)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(ErrorCode::RuntimeConflict);
    }
    let sources =
        assessment::read(UBUNTU_SOURCES, 64 * 1024).map_err(|_| ErrorCode::RuntimeConflict)?;
    if !signed_ubuntu_sources(&sources) {
        return Err(ErrorCode::RuntimeConflict);
    }
    update_indexes()
        .await
        .map_err(stopped("package indexes", ErrorCode::ResultUnavailable))?;
    // This only simulates. It cannot install or remove anything.
    let mut args = APT_OPTIONS.to_vec();
    args.extend([
        "--simulate",
        "--no-install-recommends",
        // Installed packages stay as they are. An upgrade is the owner's decision.
        "--no-upgrade",
        "--no-remove",
        "install",
        "ca-certificates",
        "conntrack",
        "curl",
        "e2fsprogs",
        "ethtool",
        "iproute2",
        "jq",
        "nginx-light",
        "nftables",
        "openssl",
        "util-linux",
        "xfsprogs",
        "zstd",
    ]);
    // A Paperplanes address has its own pinned proxy.
    if wire == Wire::V2 {
        args.retain(|name| *name != "nginx-light");
    }
    let (success, output) = assessment::tool("/usr/bin/apt-get", &args)
        .await
        .map_err(|_| ErrorCode::ResultUnavailable)?;
    if !success {
        return Err(ErrorCode::RuntimeConflict);
    }
    let rows = package_rows(&output)?;
    let mut packages = Vec::with_capacity(rows.len());
    for (name, version) in rows {
        let request = format!("{name}={version}");
        let mut args = APT_OPTIONS.to_vec();
        args.extend(["show", &request]);
        let (success, data) = assessment::tool("/usr/bin/apt-cache", &args)
            .await
            .map_err(|_| ErrorCode::ResultUnavailable)?;
        if !success {
            return Err(ErrorCode::RuntimeConflict);
        }
        packages.push(package_record(&name, &version, &data)?);
    }
    Ok(packages)
}

fn signed_ubuntu_sources(raw: &str) -> bool {
    let mut stanza_count = 0;
    for stanza in raw.split("\n\n") {
        let mut fields = std::collections::BTreeMap::new();
        for line in stanza
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        {
            let Some((name, value)) = line.split_once(':') else {
                return false;
            };
            if fields
                .insert(name.to_ascii_lowercase(), value.trim())
                .is_some()
            {
                return false;
            }
        }
        if fields.is_empty() {
            continue;
        }
        stanza_count += 1;
        if !fields.keys().all(|field| {
            matches!(
                field.as_str(),
                "types"
                    | "uris"
                    | "suites"
                    | "components"
                    | "signed-by"
                    | "architectures"
                    | "enabled"
            )
        }) || fields.get("signed-by") != Some(&"/usr/share/keyrings/ubuntu-archive-keyring.gpg")
            || !fields.get("types").is_some_and(|types| {
                types
                    .split_ascii_whitespace()
                    .all(|kind| matches!(kind, "deb" | "deb-src"))
            })
            || !fields.get("suites").is_some_and(|suites| {
                suites.split_ascii_whitespace().all(|suite| {
                    matches!(
                        suite,
                        "noble" | "noble-updates" | "noble-backports" | "noble-security"
                    )
                })
            })
        {
            return false;
        }
    }
    stanza_count != 0
}

fn package_rows(data: &[u8]) -> Result<Vec<(String, String)>, ErrorCode> {
    let data = std::str::from_utf8(data).map_err(|_| ErrorCode::ResultUnavailable)?;
    let mut result = Vec::new();
    for line in data.lines() {
        if line.starts_with("Remv ") || line.starts_with("Purg ") {
            return Err(ErrorCode::RuntimeConflict);
        }
        let Some(inst) = line.strip_prefix("Inst ") else {
            continue;
        };
        let (name, details) = inst.split_once(' ').ok_or(ErrorCode::RuntimeConflict)?;
        // For an upgrade APT places the installed version in square brackets.
        let version = details
            .strip_prefix('(')
            .and_then(|detail| detail.split_ascii_whitespace().next())
            .ok_or(ErrorCode::RuntimeConflict)?;
        if !valid_package_name(name)
            || !version
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".:+~-".contains(&byte))
        {
            return Err(ErrorCode::RuntimeConflict);
        }
        result.push((name.to_owned(), version.to_owned()));
    }
    result.sort_unstable();
    if result.len() > 128 || result.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(ErrorCode::RuntimeConflict);
    }
    Ok(result)
}

fn valid_package_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        })
}

fn package_record(name: &str, version: &str, data: &[u8]) -> Result<Value, ErrorCode> {
    let text = std::str::from_utf8(data).map_err(|_| ErrorCode::ResultUnavailable)?;
    let mut result = None;
    for paragraph in text.split("\n\n") {
        let field = |prefix: &str| paragraph.lines().find_map(|line| line.strip_prefix(prefix));
        if field("Package: ") != Some(name) || field("Version: ") != Some(version) {
            continue;
        }
        let architecture = field("Architecture: ").ok_or(ErrorCode::RuntimeConflict)?;
        let digest = field("SHA256: ").ok_or(ErrorCode::RuntimeConflict)?;
        if !matches!(architecture, "amd64" | "all") || !super::is_sha256(digest) {
            return Err(ErrorCode::RuntimeConflict);
        }
        let package =
            json!({"name":name,"version":version,"architecture":architecture,"sha256":digest});
        if result.as_ref().is_some_and(|previous| *previous != package) {
            return Err(ErrorCode::RuntimeConflict);
        }
        result = Some(package);
    }
    result.ok_or(ErrorCode::RuntimeConflict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_firewall_is_named_only_when_nothing_else_is_wrong() {
        let report = json!({
            "verdict": {"result": "ready"}, "complete": true, "inventory_partial": false, "existing": [],
            "network": {"firewall": "nftables", "ip_forward": false, "transit_range_conflict": false},
        });
        assert!(only_firewall_refused(&report));
        for (path, value) in [
            ("/network/firewall", json!("none")),
            ("/network/firewall", json!(null)),
            ("/network/ip_forward", json!(true)),
            ("/existing", json!([{"kind": "docker"}])),
            ("/verdict/result", json!("needs_changes")),
        ] {
            let mut other = report.clone();
            *other.pointer_mut(path).unwrap() = value;
            assert!(!only_firewall_refused(&other), "{path}");
        }
    }

    #[test]
    fn the_disks_are_explained_only_when_nothing_else_is_wrong() {
        let check = |id: &str, result: &str| json!({"id": id, "result": result});
        let report = json!({
            "checks": [check("dns", "pass"), check("sandbox_disk", "block"),
                check("hardware_capacity", "unknown"), check("disk_speed", "warn")],
            "errors": [], "existing": [],
            "network": {"firewall": "none", "ip_forward": false},
        });
        assert!(only_disks_refused(&report));
        for (path, value) in [
            ("/checks/0/result", json!("block")),
            ("/checks/1/result", json!("pass")),
            ("/errors", json!([{"area": "network"}])),
            ("/existing", json!([{"kind": "docker"}])),
            ("/network/firewall", json!("nftables")),
            ("/network/ip_forward", json!(true)),
        ] {
            let mut other = report.clone();
            *other.pointer_mut(path).unwrap() = value;
            assert!(!only_disks_refused(&other), "{path}");
        }
        let mut unread = report;
        unread["errors"] = json!([{"area": "disk"}]);
        assert!(only_disks_refused(&unread));
    }

    #[test]
    fn a_catalog_works_only_with_its_own_pilot() {
        let catalog = |pilot: Value| {
            let raw = json!({
                "pilot": pilot, "runtime": {}, "profiles_sha256": "", "profiles_off_sha256": "",
                "profiles_bytes": "", "profiles_off_bytes": "", "runtime_reserve_bytes": "0",
                "guard_sha256": "", "proxy_sha256": "",
            });
            parse_catalog(&raw.to_string()).map(|_| ())
        };
        let own = env!("CARGO_PKG_VERSION");
        assert_eq!(catalog(json!({"tag": format!("v{own}")})), Ok(()));
        for other in [
            json!({"tag": own}),
            json!({"tag": format!("v{own}0")}),
            json!({"tag": "v0.1.0-alpha.14"}),
            json!({"tag": null}),
            json!({}),
            json!("text"),
        ] {
            let refused = Err(ErrorCode::RuntimeUnavailable);
            assert_eq!(catalog(other.clone()), refused, "{other}");
        }
    }

    #[test]
    fn each_ca_needs_its_own_roots() {
        let allowed = |directory: &str, roots: &str| {
            let address = ManagedAddress {
                caddy: json!({}),
                ca_directory: directory.into(),
                ca_root_pem: roots.into(),
            };
            address.allowed()
        };
        let public = include_str!("../../../tests/fixtures/isrg-roots.pem");
        let second = &public[public.rfind("-----BEGIN").unwrap()..];
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let other = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap()
            .pem();
        let both = format!("{public}{other}");
        assert!(allowed(PUBLIC_CA, public));
        assert!(allowed(STAGING_CA, &both));
        assert!(allowed("https://ca.example.test/dir", &other));
        for (directory, roots) in [
            (PUBLIC_CA, both.as_str()),
            (PUBLIC_CA, &other),
            (PUBLIC_CA, second),
            (STAGING_CA, public),
            (STAGING_CA, &other),
        ] {
            assert!(!allowed(directory, roots), "{directory}");
        }
        for directory in [
            "https://ACME-V02.api.letsencrypt.org/directory",
            "https://acme-v02.api.letsencrypt.org./directory",
            "https://acme-v02.api.letsencrypt.org:443/directory",
            "http://ca.example.test/dir",
            "not a directory",
        ] {
            assert!(!allowed(directory, public), "{directory}");
        }
        for directory in [PUBLIC_CA, STAGING_CA, "https://ca.example.test/dir"] {
            assert!(!allowed(directory, ""));
        }
    }

    #[test]
    fn only_listening_sockets_hold_a_reserved_port() {
        let table = |port: &str, state: &str| {
            format!(
                "  sl  local_address rem_address   st\n   0: 0100007F:{port} 0100007F:C350 {state} 0\n"
            )
        };
        assert_eq!(serves_reserved_port(&table("01BB", "0A")), Some(true));
        assert_eq!(serves_reserved_port(&table("01BB", "06")), Some(false));
        assert_eq!(serves_reserved_port(&table("0016", "0A")), Some(false));
        assert_eq!(serves_reserved_port("header\n 0: broken"), None);
    }

    #[test]
    fn settings_kept_by_an_earlier_removal_are_found_before_the_disk_step() {
        let root = tempfile::tempdir().unwrap();
        let settings = root.path().join("etc/paperplanes");
        fs::create_dir_all(settings.join("datacenter-tls")).unwrap();
        fs::create_dir(settings.join("datacenter-install-catalogs")).unwrap();
        assert!(verify_reserved_paths(root.path()).is_ok());
        let conflict = Err(ErrorCode::RuntimeConflict);
        fs::write(settings.join("server.env"), "edited").unwrap();
        assert_eq!(verify_reserved_paths(root.path()), conflict);
        fs::remove_file(settings.join("server.env")).unwrap();
        // A Pilot folder is fine only while it is empty.
        let pilot = root.path().join("etc/pilot");
        fs::create_dir(&pilot).unwrap();
        assert!(verify_reserved_paths(root.path()).is_ok());
        for name in ["pilot.toml", "datacenter-host"] {
            fs::write(pilot.join(name), "edited").unwrap();
            assert_eq!(verify_reserved_paths(root.path()), conflict);
        }
        let named = ["datacenter-host", "pilot.toml"].map(|name| pilot.join(name));
        assert_eq!(
            kept_pilot_files(&pilot).unwrap(),
            named.map(|path| path.display().to_string())
        );
        fs::remove_dir_all(&pilot).unwrap();
        assert!(verify_reserved_paths(root.path()).is_ok());
        fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        fs::write(
            root.path().join("etc/systemd/system/pilot.service"),
            "edited",
        )
        .unwrap();
        assert_eq!(verify_reserved_paths(root.path()), conflict);
    }

    #[test]
    fn package_sources_must_use_only_the_stock_ubuntu_archive_key() {
        let stock = "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n";
        assert!(signed_ubuntu_sources(stock));
        assert!(!signed_ubuntu_sources(
            &stock.replace("noble-updates", "foreign")
        ));
        assert!(!signed_ubuntu_sources(
            &stock.replace("ubuntu-archive-keyring.gpg", "other.gpg")
        ));
        assert!(!signed_ubuntu_sources(&format!("{stock}Trusted: yes\n")));
        assert!(!signed_ubuntu_sources(&format!(
            "{stock}Signed-By: other\n"
        )));
    }

    #[test]
    fn refuse_apt_upgrades_and_removals() {
        assert!(package_rows(b"Inst xfsprogs [old] (new Ubuntu [amd64])\n").is_err());
        assert!(package_rows(b"Remv dependency [1.2]\n").is_err());
        assert_eq!(
            package_rows(b"Inst xfsprogs (1.2 Ubuntu [amd64])\n").unwrap(),
            [("xfsprogs".into(), "1.2".into())]
        );
    }

    #[test]
    fn refuse_ambiguous_package_digest() {
        let paragraph = |digest: &str| {
            format!("Package: xfsprogs\nVersion: 1.2\nArchitecture: amd64\nSHA256: {digest}\n\n")
        };
        let record = paragraph(&"a".repeat(64));
        assert!(package_record("xfsprogs", "1.2", record.as_bytes()).is_ok());
        let ambiguous = record + &paragraph(&"b".repeat(64));
        assert!(package_record("xfsprogs", "1.2", ambiguous.as_bytes()).is_err());
    }
}
