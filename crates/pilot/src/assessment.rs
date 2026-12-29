mod errors;
mod host;
mod inventory;
pub(crate) use inventory::machine_id;

use errors::{Issue, LocalIssue, ReadArea, ReadIssue};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::BTreeSet,
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};
use tokio::io::AsyncReadExt;

const RULES: &str = include_str!("../../../contracts/host-assessment-v1.rules.json");
const RELEASES: &str = "https://github.com/";
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
// Reserve space for the v0 response envelope and its request ID.
pub(crate) const REPORT_BYTES: usize = pilot_proto::MAX_MESSAGE_BYTES - 1024;
const TOOL_BYTES: usize = 1024 * 1024;
const TOOL_TIME: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Standalone,
    Connected,
}

#[derive(Default)]
pub(super) struct Errors(BTreeSet<(&'static str, &'static str)>);

impl Errors {
    fn add(&mut self, issue: impl Into<Issue>) {
        self.0.insert(issue.into().pair());
    }

    fn read<T>(&mut self, area: ReadArea, result: io::Result<T>) -> Option<T> {
        result.map_err(|error| self.add(area.io_issue(&error))).ok()
    }

    fn fact<T>(&mut self, area: ReadArea, value: Option<T>) -> Option<T> {
        if value.is_none() {
            self.add(area.issue(ReadIssue::FactUnavailable));
        }
        value
    }
}

pub(super) fn read(path: impl AsRef<Path>, max: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source exceeds limit",
        ));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}

pub(super) fn label(value: &str) -> Option<String> {
    // Refuse control characters, terminal escapes, private network identifiers
    // and strings that cannot be shown intact within the wire limit.
    let value = value.trim_matches(' ');
    if value.is_empty() || value.len() > 256 || !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return None;
    }
    let has_v4 = value
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .any(|part| {
            let octets: Vec<_> = part.trim_matches('.').split('.').collect();
            octets
                .windows(4)
                .any(|candidate| candidate.iter().all(|octet| octet.parse::<u8>().is_ok()))
        });
    let private = has_v4
        || value
            .split(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
            .any(|part| {
                part.parse::<std::net::Ipv6Addr>().is_ok() || {
                    let parts: Vec<_> = part.split(':').collect();
                    parts.len() == 6 && parts.iter().all(|p| p.len() == 2)
                }
            })
        || value
            .split(|c: char| !(c.is_ascii_hexdigit() || c == '-' || c == '.'))
            .any(|part| {
                let parts: Vec<_> = part.split('-').collect();
                parts.len() == 6 && parts.iter().all(|p| p.len() == 2)
            });
    let embedded_mac = value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| {
            part.get(..3).is_some_and(|prefix| {
                prefix.eq_ignore_ascii_case("enx") || prefix.eq_ignore_ascii_case("wlx")
            }) && part
                .get(3..15)
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        });
    (!(private || embedded_mac)).then(|| value.to_owned())
}

pub(super) async fn tool(path: &str, args: &[&str]) -> io::Result<(bool, Vec<u8>)> {
    let (ok, output, partial) = tool_prefix(path, args).await?;
    if partial {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tool output exceeds limit",
        ));
    }
    Ok((ok, output))
}

pub(super) async fn tool_prefix(path: &str, args: &[&str]) -> io::Result<(bool, Vec<u8>, bool)> {
    let mut child = tokio::process::Command::new(path)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let output = child.stdout.take().expect("piped stdout");
    tokio::time::timeout(TOOL_TIME, async {
        let mut bytes = Vec::new();
        output
            .take(TOOL_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > TOOL_BYTES {
            bytes.truncate(TOOL_BYTES);
            return Ok((true, bytes, true));
        }
        Ok((child.wait().await?.success(), bytes, false))
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

pub(crate) fn hostname() -> Option<String> {
    label(
        read("/proc/sys/kernel/hostname", 1024)
            .ok()?
            .trim_end_matches('\n'),
    )
}

pub(crate) async fn local(hide: bool) -> Value {
    let started = Instant::now();
    let started_at_ms = pilot_proto::unix_ms();
    let mut errors = Errors::default();
    let system = host::system(&mut errors).await;
    let cpu = host::cpu(&mut errors);
    let memory = host::memory(&mut errors);
    let (disks, disk_mib) =
        match tokio::time::timeout(Duration::from_secs(15), host::disks(&mut errors)).await {
            Ok(result) => result,
            Err(_) => {
                errors.add(ReadArea::Disk.issue(ReadIssue::TimedOut));
                (Vec::new(), None)
            }
        };
    let network = host::network(&mut errors).await;
    let inventory = match tokio::time::timeout(
        Duration::from_secs(15),
        inventory::collect(hide, &mut errors),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            errors.add(LocalIssue::InventoryTimedOut);
            inventory::Inventory::default()
        }
    };
    let (capacity, reason) = match (
        cpu["logical_cpus"].as_u64(),
        memory["usable_mib"].as_u64(),
        disk_mib,
    ) {
        (None, _, _) => (Value::Null, Some("cpu_unknown")),
        (_, None, _) => (Value::Null, Some("memory_unknown")),
        (_, _, None) => (Value::Null, Some("no_suitable_disk")),
        (Some(cpu_count), Some(memory), Some(disk)) => {
            let nodes = match cpu["numa_nodes"].as_u64() {
                Some(1) => Some(vec![(cpu_count, memory)]),
                Some(_) => host::numa_topology(),
                None => None,
            };
            match nodes {
                Some(nodes) => (capacity(cpu_count, memory, disk, &nodes), None),
                None => {
                    errors.add(LocalIssue::NumaTopologyUnavailable);
                    (Value::Null, Some("numa_unknown"))
                }
            }
        }
    };

    let mut report = json!({
        "schema": "paperplanes.host-assessment.v1",
        "mode": "standalone",
        "collector_version": env!("CARGO_PKG_VERSION"),
        "collected_at_ms": pilot_proto::unix_ms(),
        "started_at_ms": started_at_ms,
        "duration_ms": started.elapsed().as_millis() as u64,
        "complete": errors.0.is_empty() && !inventory.partial,
        "errors": errors.0.into_iter().map(|(area, code)| json!({"area":area,"code":code})).collect::<Vec<_>>(),
        "system": system, "cpu": cpu, "memory": memory, "disks": disks, "network": network,
        "existing": inventory.existing, "images": inventory.images,
        "workloads": inventory.workloads, "images_truncated": inventory.images_truncated,
        "workloads_truncated": inventory.workloads_truncated,
        "inventory_partial": inventory.partial,
        "checks": [], "verdict": {}, "capacity": capacity, "capacity_reason": reason,
    });
    judge(&mut report, Mode::Standalone);
    report
}

pub(crate) async fn connected(
    report: &mut Value,
    console: &url::Url,
    gateway: Option<(&url::Url, bool, &rustls::ClientConfig)>,
    ca: Option<&[u8]>,
) -> io::Result<()> {
    let client = console_probe_client(ca)?;
    let mut console_probe = console.clone();
    console_probe.set_path("/");
    let release = url::Url::parse(RELEASES).expect("constant release URL");
    let (console_result, release_result, gateway_result) = tokio::join!(
        outbound(&client, "console", console_probe),
        outbound(&client, "releases", release),
        async {
            let Some((gateway, restricted, tls)) = gateway else {
                return Ok(None);
            };
            gateway_outbound(gateway, restricted, tls).await.map(Some)
        }
    );
    let gateway_result = gateway_result?;
    let results = [Some(console_result), Some(release_result), gateway_result]
        .into_iter()
        .flatten();
    let mut dns_ok = Some(true);
    let mut outbound = Vec::new();
    for (dns, test) in results {
        match (dns_ok, dns) {
            (_, Some(false)) => dns_ok = Some(false),
            (Some(true), None) => dns_ok = None,
            _ => {}
        }
        outbound.push(test);
    }
    if let Some(synced) = host::clock_synced() {
        report["network"]["clock_synced"] = json!(synced);
        let errors = report["errors"].as_array_mut().expect("error list");
        errors.retain(|error| error["code"] != "clock_status_unavailable");
        report["complete"] = json!(errors.is_empty());
    }
    report["network"]["dns_ok"] = json!(dns_ok);
    report["network"]["outbound"] = json!(outbound);
    if dns_ok.is_none() {
        record_error(report, LocalIssue::DnsUnavailable);
    }
    judge(report, Mode::Connected);
    Ok(())
}

fn probe_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(4))
}

fn console_probe_client(ca: Option<&[u8]>) -> io::Result<reqwest::Client> {
    let mut builder = probe_client();
    if let Some(ca) = ca {
        let roots = reqwest::Certificate::from_pem_bundle(ca).map_err(io::Error::other)?;
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
    }
    builder.build().map_err(io::Error::other)
}

async fn gateway_outbound(
    gateway: &url::Url,
    restricted: bool,
    tls: &rustls::ClientConfig,
) -> io::Result<(Option<bool>, Value)> {
    let mut url = gateway.clone();
    url.set_scheme("https")
        .map_err(|()| io::ErrorKind::InvalidInput)?;
    url.set_path("/");
    url.set_query(None);
    let builder = probe_client()
        .http1_only()
        .use_preconfigured_tls(tls.clone());
    if restricted {
        let host = url.domain().ok_or(io::ErrorKind::InvalidInput)?;
        let addresses = tokio::time::timeout(
            Duration::from_secs(3),
            pilot_link::public_gateway_addresses(gateway),
        )
        .await;
        let Ok(Ok(addresses)) = addresses else {
            return Ok((
                None,
                json!({"target":"gateway","ok":false,"code":"address_unavailable"}),
            ));
        };
        let client = builder
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(io::Error::other)?;
        return Ok(outbound_http(&client, "gateway", url, Some(true)).await);
    }
    let client = builder.build().map_err(io::Error::other)?;
    Ok(outbound(&client, "gateway", url).await)
}

async fn outbound(
    client: &reqwest::Client,
    target: &'static str,
    url: url::Url,
) -> (Option<bool>, Value) {
    let dns = if let Some(host) = url.host_str() {
        let port = url.port_or_known_default().unwrap_or(443);
        match tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host, port)),
        )
        .await
        {
            Ok(Ok(mut addresses)) => Some(addresses.next().is_some()),
            Ok(Err(_)) => Some(false),
            Err(_) => None,
        }
    } else {
        None
    };
    outbound_http(client, target, url, dns).await
}

async fn outbound_http(
    client: &reqwest::Client,
    target: &'static str,
    url: url::Url,
    dns: Option<bool>,
) -> (Option<bool>, Value) {
    let (ok, code) = match dns {
        Some(true) => match client.head(url).send().await {
            Ok(_) => (true, "ok"),
            Err(error) if error.is_timeout() => (false, "timed_out"),
            Err(_) => (false, "tls_unreachable"),
        },
        Some(false) => (false, "dns_failed"),
        None => (false, "dns_unavailable"),
    };
    (dns, json!({"target":target,"ok":ok,"code":code}))
}

fn record_error(report: &mut Value, issue: LocalIssue) {
    let (area, code) = Issue::from(issue).pair();
    report["complete"] = json!(false);
    report["errors"]
        .as_array_mut()
        .expect("error list")
        .push(json!({"area":area,"code":code}));
}

pub(crate) fn encode(mut report: Value) -> io::Result<Box<RawValue>> {
    loop {
        let bytes = serde_json::to_string(&report).map_err(io::Error::other)?;
        if bytes.len() <= REPORT_BYTES {
            return RawValue::from_string(bytes).map_err(io::Error::other);
        }
        for (field, flag) in [
            ("images", "images_truncated"),
            ("workloads", "workloads_truncated"),
        ] {
            if let Some(items) = report[field]
                .as_array_mut()
                .filter(|items| !items.is_empty())
            {
                items.truncate(items.len() / 2);
                report[flag] = json!(true);
                report["inventory_partial"] = json!(true);
                if !report["errors"].as_array().is_some_and(|errors| {
                    errors
                        .iter()
                        .any(|e| e["code"] == "inventory_partial" && e["area"] == "inventory")
                }) {
                    record_error(&mut report, LocalIssue::ReportInventoryTruncated);
                }
                let mode = if report["mode"] == "connected" {
                    Mode::Connected
                } else {
                    Mode::Standalone
                };
                judge(&mut report, mode);
                break;
            }
        }
        if report["images"].as_array().is_none_or(Vec::is_empty)
            && report["workloads"].as_array().is_none_or(Vec::is_empty)
            && serde_json::to_string(&report)
                .map_err(io::Error::other)?
                .len()
                > REPORT_BYTES
        {
            let disks = report["disks"].as_array_mut().expect("disk list");
            if disks.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "assessment exceeds message limit",
                ));
            }
            disks.truncate(disks.len() / 2);
            report["capacity"] = Value::Null;
            report["capacity_reason"] = json!("disk_inventory_truncated");
            if report["errors"].as_array().is_some_and(|errors| {
                !errors
                    .iter()
                    .any(|error| error["code"] == "inventory_truncated")
            }) {
                record_error(&mut report, LocalIssue::DiskInventoryTruncated);
            }
            let mode = if report["mode"] == "connected" {
                Mode::Connected
            } else {
                Mode::Standalone
            };
            judge(&mut report, mode);
        }
    }
}

#[derive(Deserialize)]
struct Rules {
    checks: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    area: String,
    required: bool,
    fixable: bool,
    fix: String,
}

fn rules() -> Vec<Rule> {
    serde_json::from_str::<Rules>(RULES)
        .expect("shared checks are valid")
        .checks
}

fn judge(report: &mut Value, mode: Mode) {
    report["mode"] = json!(match mode {
        Mode::Standalone => "standalone",
        Mode::Connected => "connected",
    });
    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    let mut checks = Vec::new();
    let mut unsupported = false;
    let mut incomplete = false;
    for rule in rules() {
        let os = &report["system"];
        let cpu = &report["cpu"];
        let net = &report["network"];
        let required = rule.required;
        let test = match rule.id.as_str() {
            "ubuntu_24_04" => os["os_id"]
                .as_str()
                .zip(os["os_version"].as_str())
                .map(|(id, v)| id == "ubuntu" && v == "24.04"),
            "x86_64" => os["arch"].as_str().map(|arch| arch == "x86_64"),
            "systemd" => os["systemd"].as_bool(),
            "cgroup_v2" => os["cgroup_v2"].as_bool(),
            "cpu_virtualization" => cpu["virtualization"]
                .as_str()
                .map(|feature| feature != "none"),
            "kvm_create_vm" => match cpu["kvm_create_vm"].as_str() {
                Some("ok") => Some(true),
                Some("missing" | "failed") => Some(false),
                _ => None,
            },
            "sandbox_disk" => report["disks"].as_array().and_then(|items| {
                let fit = items.iter().any(|disk| disk["fit"] != "no");
                let unknown = report["errors"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|e| e["area"] == "disk"));
                (fit || !unknown).then_some(fit)
            }),
            "transit_range" => net["transit_range_conflict"]
                .as_bool()
                .map(|conflict| !conflict),
            "default_route" => net["default_route"].as_bool(),
            "dns" => net["dns_ok"].as_bool(),
            "clock_synced" => net["clock_synced"].as_bool(),
            "outbound_console" | "outbound_releases" | "outbound_gateway" => {
                let target = rule.id.strip_prefix("outbound_").expect("outbound rule");
                let result = net["outbound"]
                    .as_array()
                    .and_then(|tests| tests.iter().find(|test| test["target"] == target));
                result.and_then(|result| result["ok"].as_bool())
            }
            "hardware_capacity" => match report["capacity_reason"].as_str() {
                Some(_) => None,
                None => report["capacity"]["agent"]["fits"]
                    .as_u64()
                    .map(|fits| fits > 0),
            },
            "inventory_complete" => Some(report["complete"] == true),
            "host_in_use" => Some(
                report["existing"].as_array().is_some_and(Vec::is_empty)
                    && report["errors"].as_array().is_some_and(|errors| {
                        !errors.iter().any(|error| {
                            matches!(
                                error["area"].as_str(),
                                Some("inventory" | "docker" | "podman" | "containerd" | "images")
                            )
                        })
                    }),
            ),

            _ => None,
        };
        let (result, detail) = match (rule.id.as_str(), test, mode) {
            ("disk_speed", _, _) => ("warn", "not_measured"),
            ("inventory_complete", Some(false), _) => ("warn", "facts_unavailable"),
            ("host_in_use", Some(false), _) => ("warn", "software_present_or_unknown"),
            (_, _, Mode::Standalone) if rule.area == "network" => ("skipped", "offline"),
            ("outbound_gateway", None, _) if !required => ("skipped", "not_enrolled"),
            (_, Some(true), _) => ("pass", "ok"),
            (_, Some(false), _) => ("block", "requirement_not_met"),
            (_, None, _) => ("unknown", "fact_unavailable"),
        };
        match result {
            "block" => {
                blocking.push(rule.id.clone());
                unsupported |= !rule.fixable;
            }
            "unknown" | "skipped" if required => incomplete = true,
            "warn" => warnings.push(rule.id.clone()),
            _ => {}
        }
        checks.push(
            json!({"id":rule.id,"area":rule.area,"result":result,"detail_code":detail,"values":{}}),
        );
    }
    let result = if unsupported {
        "not_supported"
    } else if !blocking.is_empty() {
        "needs_changes"
    } else if incomplete || report["capacity"].is_null() || matches!(mode, Mode::Standalone) {
        "incomplete"
    } else {
        "ready"
    };
    report["checks"] = json!(checks);
    report["verdict"] = json!({"result":result,"blocking":blocking,"warnings":warnings});
}

fn capacity(cpu: u64, memory: u64, disk: u64, nodes: &[(u64, u64)]) -> Value {
    let node_memory: u64 = nodes.iter().map(|(_, mem)| *mem).sum();
    // The target XFS volume does not exist yet. Budget 1% plus 64 MiB
    // for its metadata and internal log, then the installer disk reserve.
    let disk = disk.saturating_sub(disk.div_ceil(100).saturating_add(64));
    let mut result = json!({"assumes":"dedicated_fresh_install_v1"});
    for (profile, vcpu, guest, promised_disk, profile_cap) in [
        ("agent", 1, 1024_u64, 4096, 4096),
        ("browser", 2, 2048, 8192, 8),
        ("desktop", 2, 4096, 16384, 4),
        ("ci", 2, 4096, 16384, 4),
    ] {
        let memory_per_vm = guest + 128 + guest.div_ceil(16) + guest.div_ceil(4).clamp(512, 4096);
        let mut cpu_fits = 0;
        let mut mem_fits = 0;
        let mut node_fits = 0;
        for (cpus, mem) in nodes {
            let reserve = 2048_u64.saturating_mul(*mem).div_ceil(node_memory.max(1));
            let by_cpu = cpus / vcpu;
            let by_mem = mem.saturating_sub(reserve) / memory_per_vm;
            cpu_fits += by_cpu;
            mem_fits += by_mem;
            node_fits += by_cpu.min(by_mem);
        }
        let mut limits = [
            ("cpu", (cpu / vcpu).min(cpu_fits)),
            (
                "memory",
                (memory.saturating_sub(2048) / memory_per_vm).min(mem_fits),
            ),
            (
                "disk",
                disk.saturating_sub(1024) / (2 * (promised_disk + 4)),
            ),
            ("server", 4096),
        ];
        let placement_limit = usize::from(cpu_fits > mem_fits);
        limits[placement_limit].1 = limits[placement_limit].1.min(node_fits);
        let (by, fits) = limits
            .into_iter()
            .min_by_key(|(_, fits)| *fits)
            .expect("capacity limits");
        let default_cap = profile_cap.min(64);
        result[profile] = json!({
            "fits":fits, "limited_by":by,
            "default_cap": (default_cap < fits).then_some(default_cap),
            "default_cap_by": (default_cap < fits).then_some(if profile_cap < 64 {"profile"} else {"server"}),
        });
    }
    result
}

pub(crate) fn print(report: &Value) {
    let verdict = report["verdict"]["result"].as_str().unwrap_or("incomplete");
    let heading = match verdict {
        "ready" => "Ready for a Paperplanes installation.",
        "needs_changes" => "This server needs changes before installation.",
        "not_supported" => "This server does not support a Paperplanes installation.",
        _ if report["mode"] == "standalone" && report["complete"] == true => {
            "No problems found. The network was not checked."
        }
        _ => "The assessment could not verify every requirement.",
    };
    println!("{heading}");
    let system = &report["system"];
    let cpu = &report["cpu"];
    let memory = &report["memory"];
    println!("Host {}", system["hostname"].as_str().unwrap_or("unknown"));
    println!(
        "OS {} {}, kernel {}, {}",
        system["os_id"].as_str().unwrap_or("unknown"),
        system["os_version"].as_str().unwrap_or("unknown"),
        system["kernel"].as_str().unwrap_or("unknown"),
        system["arch"].as_str().unwrap_or("unknown"),
    );
    println!(
        "CPU {}. {} logical CPUs, {} physical cores, {} NUMA nodes. KVM VM creation {}.",
        cpu["model"].as_str().unwrap_or("unknown"),
        count(&cpu["logical_cpus"]),
        count(&cpu["physical_cores"]),
        count(&cpu["numa_nodes"]),
        cpu["kvm_create_vm"].as_str().unwrap_or("unknown"),
    );
    println!(
        "Memory {} MiB total, {} MiB available, {} MiB swap.",
        count(&memory["total_mib"]),
        count(&memory["available_mib"]),
        count(&memory["swap_mib"])
    );
    if let Some(reserved) = memory["hugepages_reserved_mib"]
        .as_u64()
        .filter(|reserved| *reserved > 0)
    {
        println!("Capacity excludes {reserved} MiB set aside for huge pages.");
    }
    for disk in report["disks"].as_array().expect("disk inventory") {
        let size = disk["size_gib"].as_f64().map_or_else(
            || String::from("unknown size"),
            |value| format!("{value:.1} GiB"),
        );
        let fit = match disk["fit"].as_str() {
            Some("whole_disk") => "candidate disk",
            Some("partition") => "has a candidate partition",
            _ => "no candidate space",
        };
        println!(
            "{}  {}  {}",
            disk["id"].as_str().unwrap_or("disk"),
            size,
            fit
        );
    }
    for software in report["existing"].as_array().expect("software inventory") {
        println!(
            "Found {} ({}) with {} running and {} stopped",
            software["kind"].as_str().unwrap_or("software"),
            software["confidence"].as_str().unwrap_or("unknown"),
            count(&software["running"]),
            count(&software["stopped"]),
        );
    }
    if report["capacity"].is_object() {
        for label in ["agent", "browser", "desktop", "ci"] {
            let capacity = &report["capacity"][label];
            print!("Estimated {label} capacity is {}", count(&capacity["fits"]));
            if let Some(cap) = capacity["default_cap"].as_u64() {
                print!(". Default settings allow {cap}");
            }
            println!(".");
        }
    }
    let checks = report["checks"].as_array().expect("assessment checks");
    for rule in rules() {
        let check = checks.iter().find(|check| check["id"] == rule.id);
        match check.and_then(|check| check["result"].as_str()) {
            Some("block") if rule.id == "cpu_virtualization" && system["virtualized"] == "vm" => {
                println!(
                    "Enable nested virtualization in the hypervisor or use a bare metal server."
                )
            }
            Some("block") => println!("{}: {}", rule.id, rule.fix),
            Some("unknown") => println!("{}: Could not check. {}", rule.id, rule.fix),
            Some("warn") if rule.id != "disk_speed" => println!("{}: {}", rule.id, rule.fix),
            _ => {}
        }
    }
    let errors = report["errors"].as_array().expect("assessment errors");
    for error in errors {
        println!(
            "{}: {}",
            error["area"].as_str().unwrap_or("collector"),
            error["code"].as_str().unwrap_or("read_failed")
        );
    }
    println!("Disk speed is not measured.");
}

fn count(value: &Value) -> String {
    value
        .as_u64()
        .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_probe_uses_the_links_private_trust_roots() {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, SanType,
        };
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::{fs, net::Ipv4Addr, sync::Arc};
        use tokio::io::AsyncWriteExt;

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("gateway-ca.pem");
        let client_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let trusted =
            CertifiedIssuer::self_signed(ca.clone(), KeyPair::generate().unwrap()).unwrap();
        let untrusted = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let identity = pilot_proto::Identity {
            account_id: "fixture".into(),
            pilot_id: "pilot".into(),
        };
        let key = KeyPair::generate().unwrap();
        let mut client = CertificateParams::default();
        client.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client.subject_alt_names = vec![SanType::URI(identity.san_uri().try_into().unwrap())];
        fs::write(&ca_path, trusted.pem()).unwrap();
        fs::write(
            &client_path,
            client.signed_by(&key, &trusted).unwrap().pem(),
        )
        .unwrap();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        let (_, renewal) = pilot_link::Renewal::load(
            Some(&ca_path),
            &client_path,
            &key_path,
            &ca_path,
            &dir.path().join("no-renewal"),
            &identity,
        )
        .unwrap();
        let tls = renewal.server_probe_tls().unwrap();

        for (issuer, use_link_roots, expected) in [
            (&trusted, true, "ok"),
            (&trusted, false, "tls_unreachable"),
            (&untrusted, true, "tls_unreachable"),
        ] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let peer = listener.local_addr().unwrap();
            let server_key = KeyPair::generate().unwrap();
            let mut server = CertificateParams::new(vec![peer.ip().to_string()]).unwrap();
            server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let cert = server.signed_by(&server_key, issuer).unwrap();
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
            let listener_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        if request.len() == 8192 {
                            return;
                        }
                        request.push(stream.read_u8().await.unwrap());
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                }
            });
            let gateway = url::Url::parse(&format!("wss://{peer}/link")).unwrap();
            let (_, result) = if use_link_roots {
                gateway_outbound(&gateway, false, &tls).await.unwrap()
            } else {
                let url = url::Url::parse(&format!("https://{peer}/")).unwrap();
                outbound(&console_probe_client(None).unwrap(), "gateway", url).await
            };
            assert_eq!(result["code"], expected);
            assert_eq!(result["ok"], expected == "ok");
            tokio::time::timeout(Duration::from_secs(2), listener_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn shared_capacity_cases() {
        let fixtures: Value =
            serde_json::from_str(include_str!("../../../contracts/fixtures/capacity.json"))
                .unwrap();
        for case in fixtures["cases"].as_array().unwrap() {
            let cpu = case["logical_cpus"].as_u64().unwrap();
            let memory = case["memory_mib"].as_u64().unwrap()
                - case["hugepages_reserved_mib"].as_u64().unwrap();
            let nodes: Vec<(u64, u64)> = serde_json::from_value(case["numa"].clone()).unwrap();
            assert_eq!(
                capacity(cpu, memory, case["disk_mib"].as_u64().unwrap(), &nodes),
                case["result"]
            );
        }
    }

    #[test]
    fn report_error_pairs_match_the_customer_catalogue() {
        let rules: Value = serde_json::from_str(RULES).unwrap();
        let documented = rules["errors"].as_object().unwrap();
        let documented_pairs: BTreeSet<_> = documented
            .iter()
            .flat_map(|(area, codes)| {
                codes
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(move |(code, message)| {
                        assert!(message.as_str().unwrap().ends_with('.'));
                        (area.as_str(), code.as_str())
                    })
            })
            .collect();
        let emittable: BTreeSet<_> = errors::emittable_pairs().collect();
        assert_eq!(documented_pairs, emittable);
        assert_eq!(
            rules["unknown_error_message"],
            "Pilot could not read part of the server assessment."
        );
    }

    #[test]
    fn report_error_schema_accepts_future_pairs_but_bounds_identifiers() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../contracts/host-assessment-v1.schema.json"
        ))
        .unwrap();
        let validator = jsonschema::validator_for(&schema["properties"]["errors"]).unwrap();
        let future = json!({"area":"future_probe","code":"future_check_unavailable"});
        assert!(validator.is_valid(&json!([future])));
        assert!(
            !validator
                .is_valid(&json!([{"area":"Future probe","code":"future_check_unavailable"}]))
        );
        assert!(!validator.is_valid(&json!([{"area":"future_probe","code":"a".repeat(65)}])));
        assert!(!validator.is_valid(&json!([{"area":"future_probe","code":"\u{1b}[31m"}])));
        assert!(!validator.is_valid(&json!(vec![future; 129])));
    }

    #[test]
    fn shared_report_schema_and_fixtures() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../contracts/host-assessment-v1.schema.json"
        ))
        .unwrap();
        let schema = jsonschema::validator_for(&schema).unwrap();
        for (name, fixture, valid) in [
            (
                "ready",
                include_str!("../../../contracts/fixtures/ready.json"),
                true,
            ),
            (
                "raid",
                include_str!("../../../contracts/fixtures/raid.json"),
                true,
            ),
            (
                "lvm-luks",
                include_str!("../../../contracts/fixtures/lvm-luks.json"),
                true,
            ),
            (
                "no-kvm",
                include_str!("../../../contracts/fixtures/no-kvm.json"),
                true,
            ),
            (
                "e2b",
                include_str!("../../../contracts/fixtures/e2b.json"),
                true,
            ),
            (
                "daytona",
                include_str!("../../../contracts/fixtures/daytona.json"),
                true,
            ),
            (
                "docker-custom",
                include_str!("../../../contracts/fixtures/docker-custom.json"),
                true,
            ),
            (
                "incomplete",
                include_str!("../../../contracts/fixtures/incomplete.json"),
                true,
            ),
            (
                "oversized",
                include_str!("../../../contracts/fixtures/oversized.json"),
                false,
            ),
            (
                "unknown-field",
                include_str!("../../../contracts/fixtures/unknown-field.json"),
                false,
            ),
            (
                "no-kvm-bare-metal",
                include_str!("../../../contracts/fixtures/no-kvm-bare-metal.json"),
                true,
            ),
            (
                "not-supported",
                include_str!("../../../contracts/fixtures/not-supported.json"),
                true,
            ),
            (
                "unknown-error",
                include_str!("../../../contracts/fixtures/unknown-error.json"),
                true,
            ),
            (
                "inventory-read-failures",
                include_str!("../../../contracts/fixtures/inventory-read-failures.json"),
                true,
            ),
            (
                "partial-inventory",
                include_str!("../../../contracts/fixtures/partial-inventory.json"),
                true,
            ),
        ] {
            let report = serde_json::from_str::<Value>(fixture).unwrap();
            let mode = if report["mode"] == "connected" {
                Mode::Connected
            } else {
                Mode::Standalone
            };
            let mut recomputed = report.clone();
            judge(&mut recomputed, mode);
            assert_eq!(recomputed["verdict"], report["verdict"], "{name}");
            assert_eq!(recomputed["checks"], report["checks"], "{name}");
            assert_eq!(
                schema.is_valid(&report),
                valid,
                "{name}: {:?}",
                schema.validate(&report)
            );
        }
    }

    #[test]
    fn unknown_required_facts_give_incomplete() {
        let mut report: Value =
            serde_json::from_str(include_str!("../../../contracts/fixtures/ready.json")).unwrap();
        report["network"]["dns_ok"] = Value::Null;
        judge(&mut report, Mode::Connected);
        assert_eq!(report["verdict"]["result"], "incomplete");
        assert!(report["verdict"]["blocking"].as_array().unwrap().is_empty());
        report["network"]["dns_ok"] = json!(true);
        report["capacity"] = Value::Null;
        report["capacity_reason"] = json!("cpu_unknown");
        judge(&mut report, Mode::Connected);
        assert_eq!(report["verdict"]["result"], "incomplete");
    }

    #[test]
    fn labels_reject_hostile_data() {
        for input in [
            "a\nb",
            "\u{1b}[0m",
            "registry.192.0.2.1",
            "[2001:db8::1]:443",
            "aa:bb:cc:dd:ee:ff",
        ] {
            assert_eq!(label(input), None, "{input:?}");
        }
        assert!(label(&"x".repeat(1024 * 1024)).is_none());
        assert_eq!(label("ubuntu:24.04").as_deref(), Some("ubuntu:24.04"));
    }

    #[tokio::test]
    async fn tool_limits_time_and_output() {
        let error = tool("/usr/bin/sleep", &["10"]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let error = tool("/usr/bin/head", &["-c", "2000000", "/dev/zero"])
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
