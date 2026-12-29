use super::errors::{Issue, LocalIssue, RuntimeArea, RuntimeIssue};
use super::names::{image_product, version, visible_image_name};
use super::{Errors, GIB, MIB, TOOL_BYTES, read, tool, tool_prefix};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    time::Duration,
};

const DOCKER: &str = "/run/docker.sock";
const PODMAN: &str = "/run/podman/podman.sock";
const CONTAINERD: &str = "/run/containerd/containerd.sock";
const HTTP_REQUESTS: [&str; 3] = ["/version", "/containers/json?all=1", "/images/json?all=1"];
const CTR_REQUESTS: [&[&str]; 5] = [
    &["version"],
    &["namespaces", "list", "--quiet"],
    &["containers", "list"],
    &["tasks", "list"],
    &["images", "list", "--quiet"],
];

#[derive(Default)]
pub(super) struct Inventory {
    pub(super) existing: Vec<Value>,
    pub(super) images: Vec<Value>,
    pub(super) workloads: Vec<Value>,
    pub(super) images_truncated: bool,
    pub(super) workloads_truncated: bool,
    pub(super) partial: bool,
}

#[derive(Clone, Default)]
struct Evidence {
    version: Option<String>,
    sources: BTreeSet<&'static str>,
    certain: bool,
    running: Option<u64>,
    stopped: Option<u64>,
    usage: Option<CgroupLimits>,
    size: Option<f64>,
}

impl Evidence {
    fn observe(&mut self, source: &'static str, certain: bool) {
        self.sources.insert(source);
        self.certain |= certain;
    }
}

type Observed = BTreeMap<&'static str, Evidence>;
type Sizing = BTreeMap<(&'static str, Option<u64>, Option<u64>), u64>;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Container {
    id: String,
    image: String,
    #[serde(rename = "ImageID", default)]
    image_id: String,
    state: String,
    #[serde(skip)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Image {
    id: String,
    repo_tags: Option<Vec<String>>,
    size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Version {
    version: Option<String>,
    #[serde(rename = "ApiVersion")]
    api_version: Option<String>,
}

struct RuntimeList {
    version: Option<String>,
    api_minor: Option<u16>,
    containers: Vec<Container>,
    images: Vec<Image>,
    partial: bool,
    issues: BTreeSet<Issue>,
}

type RuntimeResult = Result<Option<RuntimeList>, Issue>;

struct RuntimeProbe {
    socket_present: bool,
    result: RuntimeResult,
}

async fn probe_socket(
    area: RuntimeArea,
    socket: &str,
    absent_issue: Option<Issue>,
    read_inventory: impl Future<Output = RuntimeResult>,
) -> RuntimeProbe {
    let (socket_present, result) = match is_socket(socket) {
        Ok(true) => (true, read_inventory.await),
        Ok(false) => (false, absent_issue.map_or(Ok(None), Err)),
        Err(error) => (
            false,
            Err(area.read_failure(error, area.issue(RuntimeIssue::SocketUnavailable))),
        ),
    };
    RuntimeProbe {
        socket_present,
        result,
    }
}

pub(super) async fn collect(hide: bool, key: Option<&[u8]>, errors: &mut Errors) -> Inventory {
    let recheck_deadline = tokio::time::Instant::now() + Duration::from_secs(14);
    let mut seen = Observed::new();
    local_evidence(&mut seen, errors).await;
    let docker_running = seen
        .get("docker")
        .is_some_and(|e| e.sources.contains("process_name"));
    let podman_running = service_running("podman");
    let docker_detected = seen.contains_key("docker");
    let podman_detected = seen.contains_key("podman");
    let (mut docker, mut podman, mut containerd) = tokio::join!(
        probe_socket(
            RuntimeArea::Docker,
            DOCKER,
            (docker_detected && !docker_running).then(|| LocalIssue::DockerNotRunning.into()),
            docker_compatible(DOCKER, docker_running, docker_detected),
        ),
        probe_socket(
            RuntimeArea::Podman,
            PODMAN,
            (podman_detected && !podman_running).then(|| LocalIssue::PodmanNotRunning.into()),
            docker_compatible(PODMAN, podman_running, podman_detected),
        ),
        probe_socket(RuntimeArea::Containerd, CONTAINERD, None, containerd()),
    );
    let groups = if [&docker, &podman, &containerd].into_iter().any(|probe| {
        probe.result.as_ref().is_ok_and(|runtime| {
            runtime.as_ref().is_some_and(|list| {
                list.containers
                    .iter()
                    .any(|container| needs_cgroup(&container.state))
            })
        })
    }) {
        cgroups(Path::new("/sys/fs/cgroup"), errors)
    } else {
        BTreeMap::new()
    };
    // One status pass per affected engine or namespace. The outer inventory
    // timeout still applies, and this pass has its own short shared budget.
    let deadline = recheck_deadline.min(tokio::time::Instant::now() + Duration::from_secs(3));
    let _ = tokio::time::timeout_at(deadline, async {
        tokio::join!(
            recheck_engine(RuntimeArea::Docker, DOCKER, &mut docker, &groups),
            recheck_engine(RuntimeArea::Podman, PODMAN, &mut podman, &groups),
            recheck_containerd(&mut containerd, &groups),
        )
    })
    .await;
    let lists = [
        (RuntimeArea::Docker, docker),
        (RuntimeArea::Podman, podman),
        (RuntimeArea::Containerd, containerd),
    ];
    assemble_inventory(seen, lists, &groups, hide, key, errors)
}

fn assemble_inventory(
    mut seen: Observed,
    lists: [(RuntimeArea, RuntimeProbe); 3],
    groups: &BTreeMap<String, PathBuf>,
    hide: bool,
    key: Option<&[u8]>,
    errors: &mut Errors,
) -> Inventory {
    if hide && key.is_none() {
        errors.add(LocalIssue::ImageAliasKeyUnavailable);
    }
    let mut result = Inventory::default();
    let mut sizes = Sizing::new();
    for (area, inventory) in lists {
        let kind = area.name();
        if inventory.socket_present {
            seen.entry(kind)
                .or_default()
                .observe("runtime_socket", true);
        }
        let RuntimeList {
            version,
            containers,
            images,
            partial,
            issues,
            ..
        } = match inventory.result {
            Ok(Some(value)) => value,
            Ok(None) => {
                if seen.contains_key(kind) {
                    errors.add(area.issue(RuntimeIssue::SocketUnavailable));
                }
                continue;
            }
            Err(code) => {
                errors.add(code);
                continue;
            }
        };
        for code in issues {
            errors.add(code);
        }
        result.partial |= partial;
        let entry = seen.entry(kind).or_default();
        if let Some(version) = version {
            entry.version = Some(version);
        }
        let active = containers.iter().filter(|c| running(&c.state)).count() as u64;
        entry.running = (!partial).then_some(active);
        entry.stopped = (!partial).then_some(containers.len() as u64 - active);

        let mut image_counts = BTreeMap::new();
        let mut totals = CgroupLimits {
            cpu: Limit::Value(0),
            memory: Limit::Value(0),
        };
        for container in &containers {
            *image_counts
                .entry(container.image_id.as_str())
                .or_insert(0_u64) += 1;
            let active = running(&container.state);
            if let Some((product, tag)) = image_product(&container.image) {
                let entry = seen.entry(product).or_default();
                entry.observe("container_image", true);
                entry.version = entry.version.take().or(tag);
                let counter = if active {
                    Some(&mut entry.running)
                } else if container.state != "UNKNOWN" {
                    Some(&mut entry.stopped)
                } else {
                    None
                };
                if let Some(counter) = counter {
                    *counter = Some(counter.unwrap_or(0) + 1);
                }
            }
            if active {
                let limits = if needs_cgroup(&container.state) {
                    container_limits(cgroup_path(groups, &container.id), area, errors)
                } else {
                    CgroupLimits::default()
                };
                totals.cpu = totals.cpu.add(limits.cpu);
                totals.memory = totals.memory.add(limits.memory);
                *sizes
                    .entry((kind, limits.cpu.value(), limits.memory.value()))
                    .or_default() += 1;
            }
        }
        let entry = seen.get_mut(kind).expect("seen runtime");
        entry.usage = (!partial).then_some(totals);
        entry.size = images
            .iter()
            .try_fold(0_u64, |acc, image| Some(acc.saturating_add(image.size?)))
            .filter(|_| !partial)
            .map(|bytes| bytes as f64 / GIB as f64);
        for image in &images {
            for name in image
                .repo_tags
                .iter()
                .flatten()
                .filter(|name| name.as_str() != "<none>:<none>")
            {
                if let Some((kind, tag)) = image_product(name) {
                    let entry = seen.entry(kind).or_default();
                    entry.observe("container_image", true);
                    entry.version = entry.version.take().or(tag);
                }
                if result.images.len() == 500 {
                    result.images_truncated = true;
                    continue;
                }
                let display_name = if hide { None } else { visible_image_name(name) };
                let Some(name) =
                    display_name.or_else(|| key.map(|key| super::aliases::image(key, name)))
                else {
                    errors.add(LocalIssue::ImageAliasKeyUnavailable);
                    continue;
                };
                result.images.push(json!({
                    "name":name,"runtime":kind,
                    "size_mib":image.size.map(|size| size as f64 / MIB as f64),
                    "containers": (!partial).then(|| image_counts.get(image.id.as_str()).copied().unwrap_or(0)),
                }));
            }
        }
    }
    for (kind, e) in seen {
        result.existing.push(json!({
            "kind":kind, "version":e.version, "confidence":if e.certain {"certain"} else {"likely"},
            "evidence":e.sources, "running":e.running, "stopped":e.stopped,
            "vcpus":e.usage.and_then(|limits|limits.cpu.value()).map(|cpu|cpu as f64 / 1000.0),
            "memory_mib":e.usage.and_then(|limits|limits.memory.value()), "disk_gib":e.size,
        }));
    }
    result.workloads_truncated = sizes.len() > 200;
    if result.images_truncated {
        errors.add(LocalIssue::ImageReportTruncated);
    }
    if result.workloads_truncated {
        errors.add(LocalIssue::WorkloadReportTruncated);
    }
    result.partial |= result.images_truncated || result.workloads_truncated;
    result.workloads = sizes.into_iter().take(200).map(|((kind, cpu, memory), count)|
        json!({"kind":kind,"vcpu":cpu.map(|cpu|cpu as f64 / 1000.0),"memory_mib":memory,"count":count})
    ).collect();
    result
}

fn running(state: &str) -> bool {
    matches!(
        state,
        "running" | "paused" | "restarting" | "CREATED" | "RUNNING" | "PAUSED" | "PAUSING"
    )
}

fn needs_cgroup(state: &str) -> bool {
    running(state) && state != "restarting"
}

fn cgroup_path<'a>(groups: &'a BTreeMap<String, PathBuf>, id: &str) -> Option<&'a Path> {
    groups
        .get(id)
        .map(PathBuf::as_path)
        .filter(|path| !matches!(path.try_exists(), Ok(false)))
}

fn needs_recheck(container: &Container, groups: &BTreeMap<String, PathBuf>) -> bool {
    needs_cgroup(&container.state) && cgroup_path(groups, &container.id).is_none()
}

pub(crate) fn machine_id() -> Option<String> {
    let data = read("/etc/machine-id", 128).ok()?;
    let content = data.strip_suffix('\n').unwrap_or(&data);
    (content.len() == 32
        && content
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| content.to_owned())
}

async fn socket_bytes(
    client: &reqwest::Client,
    index: usize,
    api_minor: Option<u16>,
) -> io::Result<(Vec<u8>, bool)> {
    let path = HTTP_REQUESTS[index];
    let prefix = api_minor.map_or_else(String::new, |minor| format!("/v1.{minor}"));
    let mut response = client
        .get(format!("http://localhost{prefix}{path}"))
        .send()
        .await
        .map_err(request_error)?
        .error_for_status()
        .map_err(request_error)?;
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        let remaining = TOOL_BYTES - raw.len();
        if chunk.len() > remaining {
            raw.extend_from_slice(&chunk[..remaining]);
            return Ok((raw, true));
        }
        raw.extend_from_slice(&chunk);
    }
    Ok((raw, false))
}

fn decode_list<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    truncated: bool,
) -> io::Result<(Vec<T>, bool)> {
    if !truncated {
        let mut items: Vec<T> =
            serde_json::from_slice(raw).map_err(|_| io::ErrorKind::InvalidData)?;
        let partial = items.len() > 4096;
        items.truncate(4096);
        return Ok((items, partial));
    }
    let mut rest = raw
        .trim_ascii_start()
        .strip_prefix(b"[")
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut items = Vec::new();
    while items.len() < 4096 {
        let mut entry = serde_json::Deserializer::from_slice(rest).into_iter::<T>();
        match entry.next() {
            Some(Ok(item)) => {
                rest = rest[entry.byte_offset()..].trim_ascii_start();
                // Require a delimiter before counting the value as complete.
                if let Some(after) = rest.strip_prefix(b",") {
                    items.push(item);
                    rest = after;
                } else if rest.starts_with(b"]") {
                    items.push(item);
                    break;
                } else if rest.is_empty() {
                    break;
                } else {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            Some(Err(error)) if !error.is_eof() => return Err(io::ErrorKind::InvalidData.into()),
            _ => break,
        }
    }
    Ok((items, true))
}

fn request_error(error: reqwest::Error) -> io::Error {
    let mut causes = std::error::Error::source(&error);
    while let Some(cause) = causes {
        if cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        {
            return io::ErrorKind::PermissionDenied.into();
        }
        causes = cause.source();
    }
    io::Error::from(match error.status().map(|status| status.as_u16()) {
        Some(401 | 403) => io::ErrorKind::PermissionDenied,
        _ if error.is_timeout() => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    })
}

fn runtime_client(socket: &str) -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(request_error)
}

fn reported_version(
    raw: Option<&str>,
    area: RuntimeArea,
    issues: &mut BTreeSet<Issue>,
) -> Option<String> {
    let version = raw
        .and_then(|value| version(value.trim()))
        .map(str::to_owned);
    if raw.is_none_or(|value| value.trim().is_empty()) {
        issues.insert(area.issue(RuntimeIssue::VersionUnavailable));
    }
    version
}

fn containerd_version(text: &str, issues: &mut BTreeSet<Issue>) -> Option<String> {
    let raw = text
        .lines()
        .skip_while(|line| line.trim() != "Server:")
        .skip(1)
        .find_map(|line| line.trim().strip_prefix("Version:"));
    reported_version(raw, RuntimeArea::Containerd, issues)
}

fn is_socket(path: &str) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.file_type().is_socket()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn service_running(name: &str) -> bool {
    let path = format!("/sys/fs/cgroup/system.slice/{name}.service/cgroup.events");
    read(path, 1024).is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

async fn docker_compatible(socket: &'static str, running: bool, detected: bool) -> RuntimeResult {
    let (area, not_running) = if socket == PODMAN {
        (RuntimeArea::Podman, LocalIssue::PodmanNotRunning)
    } else {
        (RuntimeArea::Docker, LocalIssue::DockerNotRunning)
    };
    if !running {
        return if detected {
            Err(not_running.into())
        } else {
            Ok(None)
        };
    }
    let client = runtime_client(socket)
        .map_err(|err| area.read_failure(err, area.issue(RuntimeIssue::SocketUnavailable)))?;
    let (raw_version, truncated) = socket_bytes(&client, 0, None)
        .await
        .map_err(|err| area.read_failure(err, area.issue(RuntimeIssue::VersionUnavailable)))?;
    if truncated {
        return Err(area.issue(RuntimeIssue::VersionUnavailable));
    }
    let version: Version = serde_json::from_slice(&raw_version)
        .map_err(|_| area.issue(RuntimeIssue::VersionUnavailable))?;
    let minor = if socket == PODMAN {
        40
    } else {
        api_minor(version.api_version.as_deref())
            .ok_or(area.issue(RuntimeIssue::VersionUnavailable))?
    };
    let mut issues = BTreeSet::new();
    let version = reported_version(version.version.as_deref(), area, &mut issues);
    let (containers, images, partial) = match engine_lists(&client, area, minor, &mut issues).await
    {
        Ok(lists) => lists,
        Err(issue) => {
            issues.insert(issue);
            (Vec::new(), Vec::new(), true)
        }
    };
    Ok(Some(RuntimeList {
        version,
        api_minor: Some(minor),
        containers,
        images,
        partial,
        issues,
    }))
}

async fn engine_lists(
    client: &reqwest::Client,
    area: RuntimeArea,
    minor: u16,
    issues: &mut BTreeSet<Issue>,
) -> Result<(Vec<Container>, Vec<Image>, bool), Issue> {
    let reads = |index, code| async move {
        socket_bytes(client, index, Some(minor))
            .await
            .map_err(|err| area.read_failure(err, code))
    };
    let (containers, images) = tokio::try_join!(
        reads(1, area.issue(RuntimeIssue::ContainerListUnavailable)),
        reads(2, area.issue(RuntimeIssue::ImageListUnavailable)),
    )?;
    let (containers, containers_partial) = decode_list(&containers.0, containers.1)
        .map_err(|_| area.issue(RuntimeIssue::ContainerListUnavailable))?;
    let (images, images_partial) = decode_list(&images.0, images.1)
        .map_err(|_| area.issue(RuntimeIssue::ImageListUnavailable))?;
    if containers_partial {
        issues.insert(area.issue(RuntimeIssue::ContainerListTruncated));
    }
    if images_partial {
        issues.insert(area.issue(RuntimeIssue::ImageListTruncated));
    }
    Ok((containers, images, containers_partial || images_partial))
}

fn api_minor(version: Option<&str>) -> Option<u16> {
    let minor = version?.strip_prefix("1.")?;
    if minor.len() > 3 || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    minor.parse::<u16>().ok().filter(|number| *number >= 40)
}

async fn ctr(index: usize, namespace: Option<&str>) -> io::Result<(String, bool)> {
    let mut command = vec!["--address", CONTAINERD];
    if let Some(namespace) = namespace {
        command.extend(["--namespace", namespace]);
    }
    command.extend_from_slice(CTR_REQUESTS[index]);
    let (ok, mut out, partial) = tool_prefix("/usr/bin/ctr", &command).await?;
    if !ok {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    if partial {
        let end = out
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |index| index + 1);
        out.truncate(end);
    }
    Ok((
        String::from_utf8(out).map_err(|_| io::ErrorKind::InvalidData)?,
        partial,
    ))
}

async fn read_ctr(
    index: usize,
    namespace: Option<&str>,
    issue: Issue,
) -> Result<(String, bool), Issue> {
    ctr(index, namespace)
        .await
        .map_err(|err| RuntimeArea::Containerd.read_failure(err, issue))
}

async fn containerd() -> RuntimeResult {
    let area = RuntimeArea::Containerd;
    let (version, namespaces) = tokio::join!(
        read_ctr(0, None, area.issue(RuntimeIssue::VersionUnavailable)),
        read_ctr(1, None, LocalIssue::NamespaceListUnavailable.into()),
    );
    let (version, version_partial) = version?;
    let mut issues = BTreeSet::new();
    if version_partial {
        issues.insert(area.issue(RuntimeIssue::VersionUnavailable));
    }
    let version = containerd_version(&version, &mut issues);
    let mut partial = false;
    let (namespaces, namespaces_partial) = match namespaces {
        Ok(namespaces) => namespaces,
        Err(issue) => {
            issues.insert(issue);
            partial = true;
            (String::new(), false)
        }
    };
    partial |= namespaces_partial;
    let mut listed_containers = Vec::new();
    let mut listed_images = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(7);
    let (namespaces, limited) = limited_namespaces(&namespaces);
    if limited || namespaces_partial {
        issues.insert(LocalIssue::NamespaceListTruncated.into());
    }
    partial |= limited;
    for namespace in namespaces {
        if !pilot_proto::valid_identifier(namespace) {
            issues.insert(LocalIssue::NamespaceListUnavailable.into());
            partial = true;
            continue;
        }
        let reads = tokio::time::timeout_at(deadline, async {
            tokio::try_join!(
                read_ctr(
                    2,
                    Some(namespace),
                    area.issue(RuntimeIssue::ContainerListUnavailable)
                ),
                read_ctr(3, Some(namespace), LocalIssue::TaskListUnavailable.into()),
                read_ctr(
                    4,
                    Some(namespace),
                    area.issue(RuntimeIssue::ImageListUnavailable)
                )
            )
        })
        .await;
        let ((containers, a), (tasks, b), (images, c)) =
            match reads.unwrap_or(Err(LocalIssue::NamespaceReadTimedOut.into())) {
                Ok(lists) => lists,
                Err(code) => {
                    issues.insert(code);
                    partial = true;
                    break;
                }
            };
        for (truncated, code) in [
            (a, area.issue(RuntimeIssue::ContainerListTruncated)),
            (b, LocalIssue::TaskListTruncated.into()),
            (c, area.issue(RuntimeIssue::ImageListTruncated)),
        ] {
            if truncated {
                issues.insert(code);
                partial = true;
            }
        }
        let Ok((tasks, unknown_task)) = parse_ctr_tasks(&tasks) else {
            issues.insert(LocalIssue::TaskListUnavailable.into());
            partial = true;
            continue;
        };
        if unknown_task {
            record_unknown_task(&mut partial, &mut issues);
        }
        for line in containers.lines().skip(1) {
            let mut columns = line.split_ascii_whitespace();
            let (Some(id), Some(image)) = (columns.next(), columns.next()) else {
                issues.insert(area.issue(RuntimeIssue::ContainerListUnavailable));
                partial = true;
                continue;
            };
            if listed_containers.len() >= 4096 {
                issues.insert(area.issue(RuntimeIssue::ContainerListTruncated));
                partial = true;
                break;
            }
            if !pilot_proto::valid_identifier(id) {
                issues.insert(area.issue(RuntimeIssue::ContainerListUnavailable));
                partial = true;
                continue;
            }
            listed_containers.push(Container {
                id: id.to_owned(),
                image: image.to_owned(),
                image_id: image.to_owned(),
                state: tasks
                    .get(id)
                    .copied()
                    .unwrap_or(if b { "UNKNOWN" } else { "STOPPED" })
                    .to_owned(),
                namespace: Some(namespace.to_owned()),
            });
        }
        for name in images.lines() {
            if listed_images.len() >= 501 {
                issues.insert(area.issue(RuntimeIssue::ImageListTruncated));
                partial = true;
                break;
            }
            listed_images.push(Image {
                id: name.to_owned(),
                repo_tags: Some(vec![name.to_owned()]),
                // The metadata-only list returns references. Size calculation
                // would read the image manifests and contents.
                size: None,
            });
        }
    }
    Ok(Some(RuntimeList {
        version,
        api_minor: None,
        containers: listed_containers,
        images: listed_images,
        partial,
        issues,
    }))
}

async fn recheck_engine(
    area: RuntimeArea,
    socket: &str,
    probe: &mut RuntimeProbe,
    groups: &BTreeMap<String, PathBuf>,
) {
    let Ok(Some(list)) = &mut probe.result else {
        return;
    };
    let Some(minor) = list.api_minor else { return };
    if !list.containers.iter().any(|row| needs_recheck(row, groups)) {
        return;
    }
    let Ok(client) = runtime_client(socket) else {
        return;
    };
    let Ok((raw, over)) = socket_bytes(&client, 1, Some(minor)).await else {
        return;
    };
    let Ok((latest, partial)) = decode_list::<Container>(&raw, over) else {
        return;
    };
    let states: BTreeMap<_, _> = latest
        .iter()
        .map(|row| (row.id.as_str(), row.state.as_str()))
        .collect();
    apply_recheck(list, area, None, &states, partial, groups);
}

async fn recheck_containerd(probe: &mut RuntimeProbe, groups: &BTreeMap<String, PathBuf>) {
    let Ok(Some(list)) = &mut probe.result else {
        return;
    };
    let namespaces: BTreeSet<_> = list
        .containers
        .iter()
        .filter(|row| needs_recheck(row, groups))
        .filter_map(|row| row.namespace.clone())
        .collect();
    for namespace in namespaces {
        let Ok((text, truncated)) =
            read_ctr(3, Some(&namespace), LocalIssue::TaskListUnavailable.into()).await
        else {
            continue;
        };
        let Ok((tasks, unknown)) = parse_ctr_tasks(&text) else {
            continue;
        };
        if unknown {
            record_unknown_task(&mut list.partial, &mut list.issues);
        }
        apply_recheck(
            list,
            RuntimeArea::Containerd,
            Some(&namespace),
            &tasks,
            truncated,
            groups,
        );
    }
}

fn apply_recheck(
    list: &mut RuntimeList,
    area: RuntimeArea,
    namespace: Option<&str>,
    states: &BTreeMap<&str, &str>,
    truncated: bool,
    groups: &BTreeMap<String, PathBuf>,
) {
    let in_scope = |row: &Container| row.namespace.as_deref() == namespace;
    let known: BTreeSet<_> = list
        .containers
        .iter()
        .filter(|row| in_scope(row))
        .map(|row| row.id.as_str())
        .collect();
    if states
        .iter()
        .any(|(id, state)| running(state) && !known.contains(id))
    {
        list.partial = true;
        list.issues
            .insert(area.issue(RuntimeIssue::InventoryChanged));
    }
    list.containers.retain_mut(|row| {
        if !in_scope(row) {
            return true;
        }
        if let Some(state) = states.get(row.id.as_str()) {
            if needs_recheck(row, groups) {
                row.state = (*state).to_owned();
            }
            return true;
        }
        // A containerd task list sees live tasks but not installed,
        // stopped containers. Preserve previously observed stopped rows.
        truncated || (namespace.is_some() && !running(&row.state))
    });
}

fn limited_namespaces(raw: &str) -> (Vec<&str>, bool) {
    let mut lines = raw.lines();
    let namespaces = (&mut lines).take(12).collect();
    (namespaces, lines.next().is_some())
}

fn record_unknown_task(partial: &mut bool, issues: &mut BTreeSet<Issue>) {
    *partial = true;
    issues.insert(LocalIssue::TaskListUnavailable.into());
}

fn parse_ctr_tasks(text: &str) -> io::Result<(BTreeMap<&str, &str>, bool)> {
    let mut unknown = false;
    let tasks = parse_ctr_rows(text, &mut unknown)?;
    Ok((tasks, unknown))
}

fn parse_ctr_rows<'a>(text: &'a str, unknown: &mut bool) -> io::Result<BTreeMap<&'a str, &'a str>> {
    text.lines()
        .skip(1)
        .map(|line| {
            let mut columns = line.split_ascii_whitespace();
            let id = columns
                .next()
                .filter(|id| pilot_proto::valid_identifier(id))
                .ok_or(io::ErrorKind::InvalidData)?;
            let _pid = columns
                .next()
                .and_then(|pid| pid.parse::<u32>().ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            let state = match columns.next().ok_or(io::ErrorKind::InvalidData)? {
                state @ ("CREATED" | "RUNNING" | "STOPPED" | "PAUSED" | "PAUSING") => state,
                _ => {
                    *unknown = true;
                    "UNKNOWN"
                }
            };
            Ok((id, state))
        })
        .collect()
}

fn package_version(raw: &str) -> Option<String> {
    let upstream = match raw.split_once(':') {
        Some((epoch, version))
            if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) =>
        {
            version
        }
        Some(_) => return None,
        None => raw,
    };
    let upstream = upstream.split('-').next()?;
    let upstream = match upstream.split_once('+') {
        Some((version, suffix)) => {
            let suffix = suffix
                .strip_prefix("dfsg")
                .or_else(|| suffix.strip_prefix("ds"))?;
            if !suffix.is_empty()
                && !suffix
                    .strip_prefix('.')
                    .unwrap_or(suffix)
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            version
        }
        None => upstream,
    };
    version(upstream)
        .or_else(|| super::names::dated_version(upstream))
        .map(str::to_owned)
}

fn packages(text: &str) -> BTreeMap<&str, &str> {
    text.lines()
        .filter_map(|line| {
            let (package, rest) = line.split_once('\t')?;
            let (state, version) = rest.split_once('\t')?;
            state
                .starts_with("ii")
                .then_some((package.split(':').next()?, version))
        })
        .collect()
}

async fn local_evidence(seen: &mut Observed, errors: &mut Errors) {
    const BINARIES: &[(&str, &str)] = &[
        ("firecracker", "firecracker"),
        ("cloud_hypervisor", "cloud-hypervisor"),
        ("qemu", "qemu-system-x86_64"),
        ("qemu", "qemu-system-aarch64"),
        ("gvisor", "runsc"),
        ("gvisor", "containerd-shim-runsc-v1"),
        ("kata", "kata-runtime"),
        ("kata", "containerd-shim-kata-v2"),
        ("docker", "dockerd"),
        ("podman", "podman"),
        ("containerd", "containerd"),
        ("kubernetes", "kubelet"),
        ("kubernetes", "k3s"),
        ("nomad", "nomad"),
        ("daytona", "daytona-runner"),
        ("paperplanes", "paperplanes"),
    ];
    const UNITS: &[(&str, &str)] = &[
        ("docker", "docker.service"),
        ("podman", "podman.socket"),
        ("containerd", "containerd.service"),
        ("kubernetes", "kubelet.service"),
        ("kubernetes", "k3s.service"),
        ("kubernetes", "k3s-agent.service"),
        ("nomad", "nomad.service"),
        ("tensorlake", "tensorlake-dataplane.service"),
        ("daytona", "daytona-runner.service"),
        ("paperplanes", "paperplanes-node.service"),
        ("paperplanes", "paperplanes-server.service"),
    ];
    const PACKAGES: &[(&str, &str)] = &[
        ("docker", "docker-ce"),
        ("docker", "docker.io"),
        ("podman", "podman"),
        ("containerd", "containerd.io"),
        ("containerd", "containerd"),
        ("gvisor", "runsc"),
        ("kata", "kata-runtime"),
        ("qemu", "qemu-system-x86"),
        ("qemu", "qemu-system-arm"),
        ("kubernetes", "kubelet"),
        ("nomad", "nomad"),
    ];
    for (kind, binary) in BINARIES {
        if [
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/opt/kata/bin",
        ]
        .into_iter()
        .any(|dir| Path::new(dir).join(binary).is_file())
        {
            seen.entry(kind).or_default().observe("binary", true);
        }
    }
    for (kind, unit) in UNITS {
        if [
            "/etc/systemd/system",
            "/run/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ]
        .into_iter()
        .any(|dir| Path::new(dir).join(unit).exists())
        {
            seen.entry(kind).or_default().observe("unit", true);
        }
    }

    let format = concat!(
        "-f=",
        "$",
        "{binary:Package}\t",
        "$",
        "{db:Status-Abbrev}\t",
        "$",
        "{Version}\n"
    );
    let package_rows = tool("/usr/bin/dpkg-query", &["-W", format]).await;
    if let Ok((true, bytes)) = package_rows {
        if let Ok(raw) = std::str::from_utf8(&bytes) {
            let records = packages(raw);
            for (kind, package) in PACKAGES {
                if let Some(version) = records.get(package) {
                    let entry = seen.entry(kind).or_default();
                    entry.observe("package", true);
                    entry.version = entry.version.take().or_else(|| package_version(version));
                }
            }
        } else {
            errors.add(LocalIssue::InvalidPackageInventory);
        }
    } else {
        errors.add(LocalIssue::PackageInventoryUnavailable);
    }

    let mut orchestrator = false;
    let Ok(processes) = fs::read_dir("/proc") else {
        errors.add(LocalIssue::ProcessInventoryUnavailable);
        return;
    };
    for (index, entry) in processes.enumerate() {
        if index >= 16384 {
            errors.add(LocalIssue::ProcessInventoryTruncated);
            break;
        }
        let Ok(entry) = entry else {
            errors.add(LocalIssue::ProcessInventoryUnavailable);
            continue;
        };
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        match read(entry.path().join("comm"), 256) {
            Ok(comm) => {
                let product = match comm.trim_end_matches('\n') {
                    "firecracker" => Some("firecracker"),
                    "cloud-hyperviso" => Some("cloud_hypervisor"),
                    "qemu-system-x86" | "qemu-system-aar" => Some("qemu"),
                    "runsc" | "runsc-sandbox" => Some("gvisor"),
                    "kata-runtime" | "kata-shim" => Some("kata"),
                    "dockerd" => Some("docker"),
                    "podman" => Some("podman"),
                    "containerd" => Some("containerd"),
                    "kubelet" | "k3s-server" | "k3s-agent" => Some("kubernetes"),
                    "nomad" => Some("nomad"),
                    "daytona-runner" => Some("daytona"),
                    "paperplanes" => Some("paperplanes"),
                    "orchestrator" => {
                        orchestrator = true;
                        None
                    }
                    _ => None,
                };
                if let Some(kind) = product {
                    let entry = seen.entry(kind).or_default();
                    entry.observe("process_name", false);
                    if matches!(kind, "firecracker" | "qemu" | "cloud_hypervisor") {
                        entry.running = Some(entry.running.unwrap_or(0) + 1);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => errors.add(LocalIssue::ProcessInventoryUnavailable),
        }
    }
    if orchestrator && seen.contains_key("nomad") && seen.contains_key("firecracker") {
        // The retired Nomad raw_exec job's name alone is not a unique signature.
        seen.entry("e2b")
            .or_default()
            .observe("process_name", false);
    }
}

fn cgroup_id(name: &str) -> Option<&str> {
    let name = name.strip_suffix(".scope").unwrap_or(name);
    let id = ["docker-", "libpod-", "cri-containerd-", "crio-"]
        .into_iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);
    (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

fn cgroup_entry<T>(result: io::Result<T>, is_root: bool, errors: &mut Errors) -> Option<T> {
    match result {
        Ok(entry) => Some(entry),
        Err(error) if !is_root && error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => {
            errors.add(LocalIssue::CgroupInventoryUnavailable);
            None
        }
    }
}

fn cgroups(root: &Path, errors: &mut Errors) -> BTreeMap<String, PathBuf> {
    let mut result = BTreeMap::new();
    let mut directories = vec![(root.to_path_buf(), 0)];
    let mut visited = 0;
    while let Some((path, depth)) = directories.pop() {
        let Some(entries) = cgroup_entry(fs::read_dir(path), depth == 0, errors) else {
            continue;
        };
        for entry in entries {
            visited += 1;
            if visited > 32768 {
                errors.add(LocalIssue::CgroupInventoryTruncated);
                return result;
            }
            let Some(entry) = cgroup_entry(entry, false, errors) else {
                continue;
            };
            let Some(file_type) = cgroup_entry(entry.file_type(), false, errors) else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            if let Some(id) = entry.file_name().to_str().and_then(cgroup_id) {
                result.entry(id.to_owned()).or_insert_with(|| entry.path());
            }
            if depth < 12 {
                directories.push((entry.path(), depth + 1));
            } else {
                errors.add(LocalIssue::CgroupInventoryTruncated);
            }
        }
    }
    result
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Limit {
    Value(u64),
    Unlimited,
    #[default]
    Unknown,
}

impl Limit {
    fn value(self) -> Option<u64> {
        match self {
            Self::Value(value) => Some(value),
            Self::Unlimited | Self::Unknown => None,
        }
    }

    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Unlimited, _) | (_, Self::Unlimited) => Self::Unlimited,
            (Self::Value(a), Self::Value(b)) => Self::Value(a.saturating_add(b)),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CgroupLimits {
    cpu: Limit,
    memory: Limit,
}

fn container_limits(path: Option<&Path>, area: RuntimeArea, errors: &mut Errors) -> CgroupLimits {
    let Some(path) = path else {
        errors.add(area.issue(RuntimeIssue::ContainerCgroupUnavailable));
        return CgroupLimits::default();
    };
    let limits = cgroup_limits(path);
    if limits.cpu == Limit::Unknown {
        errors.add(area.issue(RuntimeIssue::CpuLimitUnavailable));
    }
    if limits.memory == Limit::Unknown {
        errors.add(area.issue(RuntimeIssue::MemoryLimitUnavailable));
    }
    limits
}

fn cgroup_limits(path: &Path) -> CgroupLimits {
    let cpu = read(path.join("cpu.max"), 128);
    let memory = read(path.join("memory.max"), 128);
    CgroupLimits {
        cpu: cpu.as_deref().ok().and_then(cpu_limit).unwrap_or_default(),
        memory: match memory.as_deref().map(str::trim) {
            Ok("max") => Limit::Unlimited,
            Ok(raw) => raw
                .parse::<u64>()
                .map(|bytes| Limit::Value(bytes / MIB))
                .unwrap_or_default(),
            Err(_) => Limit::Unknown,
        },
    }
}

fn cpu_limit(cpu: &str) -> Option<Limit> {
    let mut parts = cpu.split_ascii_whitespace();
    let quota = parts.next()?;
    let period: u64 = parts.next()?.parse().ok()?;
    if period == 0 || parts.next().is_some() {
        return None;
    }
    if quota == "max" {
        return Some(Limit::Unlimited);
    }
    let milli = quota.parse::<u64>().ok()?.checked_mul(1000)? / period;
    (milli > 0).then_some(Limit::Value(milli))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(rows: &[(&str, &str)], image_size: Option<u64>) -> RuntimeResult {
        Ok(Some(RuntimeList {
            version: None,
            api_minor: None,
            containers: rows
                .iter()
                .map(|(id, image)| Container {
                    id: (*id).into(),
                    image: (*image).into(),
                    image_id: (*image).into(),
                    state: "running".into(),
                    namespace: None,
                })
                .collect(),
            images: vec![Image {
                id: "ubuntu:latest".into(),
                repo_tags: Some(vec!["ubuntu:latest".into()]),
                size: image_size,
            }],
            partial: false,
            issues: BTreeSet::new(),
        }))
    }

    fn probe(result: RuntimeResult) -> RuntimeProbe {
        RuntimeProbe {
            socket_present: matches!(&result, Ok(Some(_))),
            result,
        }
    }

    fn task_state(state: &str) -> (String, bool, BTreeSet<Issue>) {
        let text = format!("TASK PID STATUS\nworkload 42 {state}\n");
        let (tasks, unknown) = parse_ctr_tasks(&text).unwrap();
        let mut partial = false;
        let mut issues = BTreeSet::new();
        if unknown {
            record_unknown_task(&mut partial, &mut issues);
        }
        (tasks["workload"].to_owned(), partial, issues)
    }

    #[test]
    fn created_task_is_active() {
        let (state, partial, issues) = task_state("CREATED");
        assert!(running(&state));
        assert!(!partial && issues.is_empty());
    }

    #[test]
    fn pausing_task_is_active() {
        let (state, partial, issues) = task_state("PAUSING");
        assert!(running(&state));
        assert!(!partial && issues.is_empty());
    }

    #[test]
    fn unknown_task_is_partial() {
        let (state, partial, issues) = task_state("UNKNOWN");
        assert_eq!(state, "UNKNOWN");
        assert!(partial);
        assert_eq!(
            issues,
            BTreeSet::from([LocalIssue::TaskListUnavailable.into()])
        );
    }

    #[test]
    fn unrecognized_task_is_partial() {
        let (state, partial, issues) = task_state("UNRECOGNIZED");
        assert_eq!(state, "UNKNOWN");
        assert!(partial);
        assert_eq!(
            issues,
            BTreeSet::from([LocalIssue::TaskListUnavailable.into()])
        );
    }

    #[test]
    fn missing_child_cgroup_directory_is_normal_churn() {
        let parent = tempfile::tempdir().unwrap();
        let vanished = parent.path().join("gone");
        let mut errors = Errors::default();
        assert!(cgroup_entry(fs::read_dir(&vanished), false, &mut errors).is_none());
        assert!(errors.0.is_empty());
        assert!(cgroup_entry(fs::read_dir(&vanished), true, &mut errors).is_none());
        assert_eq!(
            errors.0,
            BTreeSet::from([("inventory", "cgroup_inventory_unavailable")])
        );
    }

    #[test]
    fn restarting_container_does_not_require_cgroup() {
        let mut docker = runtime(&[("workload", "ubuntu:latest")], None)
            .unwrap()
            .unwrap();
        docker.containers[0].state = "restarting".into();
        let groups = BTreeMap::new();
        assert!(!needs_recheck(&docker.containers[0], &groups));
        let mut errors = Errors::default();
        let inventory = assemble_inventory(
            Observed::new(),
            [
                (RuntimeArea::Docker, probe(Ok(Some(docker)))),
                (RuntimeArea::Podman, probe(Ok(None))),
                (RuntimeArea::Containerd, probe(Ok(None))),
            ],
            &groups,
            false,
            None,
            &mut errors,
        );
        assert_eq!(inventory.existing[0]["running"], 1);
        assert_eq!(inventory.workloads[0]["count"], 1);
        assert!(errors.0.is_empty());
    }

    #[test]
    fn missing_cgroup_uses_one_fresh_container_state() {
        let mut docker = runtime(&[("workload", "ubuntu:latest")], None)
            .unwrap()
            .unwrap();
        let groups = BTreeMap::new();
        assert!(needs_recheck(&docker.containers[0], &groups));
        apply_recheck(
            &mut docker,
            RuntimeArea::Docker,
            None,
            &BTreeMap::new(),
            true,
            &groups,
        );
        assert!(needs_recheck(&docker.containers[0], &groups));
        apply_recheck(
            &mut docker,
            RuntimeArea::Docker,
            None,
            &BTreeMap::from([("workload", "exited")]),
            false,
            &groups,
        );
        assert!(!needs_recheck(&docker.containers[0], &groups));
        let mut errors = Errors::default();
        let inventory = assemble_inventory(
            Observed::new(),
            [
                (RuntimeArea::Docker, probe(Ok(Some(docker)))),
                (RuntimeArea::Podman, probe(Ok(None))),
                (RuntimeArea::Containerd, probe(Ok(None))),
            ],
            &groups,
            false,
            None,
            &mut errors,
        );
        assert_eq!(inventory.existing[0]["running"], 0);
        assert_eq!(inventory.existing[0]["stopped"], 1);
        assert!(errors.0.is_empty());
    }

    #[test]
    fn recheck_marks_a_new_active_id_as_partial() {
        for (area, namespace, state) in [
            (RuntimeArea::Docker, None, "running"),
            (RuntimeArea::Containerd, Some("fixture"), "CREATED"),
        ] {
            let mut list = runtime(&[("old", "ubuntu")], None).unwrap().unwrap();
            list.containers[0].namespace = namespace.map(str::to_owned);
            apply_recheck(
                &mut list,
                area,
                namespace,
                &BTreeMap::from([("old", state), ("new", state)]),
                false,
                &BTreeMap::new(),
            );
            assert!(list.partial);
            assert_eq!(
                list.issues,
                BTreeSet::from([area.issue(RuntimeIssue::InventoryChanged)])
            );
        }
    }

    #[test]
    fn recheck_drops_vanished_active_ids_and_preserves_installed_stopped_tasks() {
        for (area, namespace) in [
            (RuntimeArea::Docker, None),
            (RuntimeArea::Containerd, Some("fixture")),
        ] {
            let mut list = runtime(&[("vanished", "ubuntu"), ("installed", "ubuntu")], None)
                .unwrap()
                .unwrap();
            for row in &mut list.containers {
                row.namespace = namespace.map(str::to_owned);
            }
            list.containers[1].state = "STOPPED".to_owned();
            let states = if namespace.is_some() {
                BTreeMap::new()
            } else {
                BTreeMap::from([("installed", "exited")])
            };
            apply_recheck(&mut list, area, namespace, &states, false, &BTreeMap::new());
            assert_eq!(list.containers.len(), 1);
            assert_eq!(list.containers[0].id, "installed");
        }
    }

    #[tokio::test]
    async fn present_socket_survives_first_read_failure() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("engine.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let area = RuntimeArea::Containerd;
        let failure = area.issue(RuntimeIssue::AccessDenied);
        let engine =
            probe_socket(area, socket.to_str().unwrap(), None, async { Err(failure) }).await;
        let mut errors = Errors::default();
        let inventory = assemble_inventory(
            Observed::new(),
            [
                (RuntimeArea::Docker, probe(Ok(None))),
                (RuntimeArea::Podman, probe(Ok(None))),
                (area, engine),
            ],
            &BTreeMap::new(),
            false,
            None,
            &mut errors,
        );
        assert_eq!(inventory.existing.len(), 1);
        assert_eq!(inventory.existing[0]["kind"], "containerd");
        assert_eq!(inventory.existing[0]["evidence"], json!(["runtime_socket"]));
        assert_eq!(inventory.existing[0]["running"], Value::Null);
        assert_eq!(errors.0, BTreeSet::from([failure.pair()]));
    }

    #[test]
    fn docker_without_version_reports_unavailable() {
        let reply: Version = serde_json::from_str(r#"{"ApiVersion":"1.51"}"#).unwrap();
        let area = RuntimeArea::Docker;
        let mut issues = BTreeSet::new();
        assert!(reported_version(reply.version.as_deref(), area, &mut issues).is_none());
        assert_eq!(
            issues,
            BTreeSet::from([area.issue(RuntimeIssue::VersionUnavailable)])
        );
    }

    #[test]
    fn containerd_without_server_section_reports_unavailable() {
        let mut issues = BTreeSet::new();
        assert!(containerd_version("Client:\n  Version: 2.1.0\n", &mut issues).is_none());
        assert_eq!(
            issues,
            BTreeSet::from([RuntimeArea::Containerd.issue(RuntimeIssue::VersionUnavailable)])
        );
        issues.clear();
        assert_eq!(
            containerd_version(
                "Client:\n  Version: 2.1.0\nServer:\n  Version: 2.0.0\n",
                &mut issues
            )
            .as_deref(),
            Some("2.0.0")
        );
        assert!(issues.is_empty());
    }

    #[test]
    fn inventory_sources_can_omit_facts_without_a_warning() {
        let mut seen = Observed::new();
        seen.entry("firecracker")
            .or_default()
            .observe("process_name", false);
        seen.get_mut("firecracker").unwrap().running = Some(1);
        let mut errors = Errors::default();
        let cgroup = tempfile::tempdir().unwrap();
        fs::write(cgroup.path().join("cpu.max"), "max 100000\n").unwrap();
        fs::write(cgroup.path().join("memory.max"), "max\n").unwrap();
        let groups = BTreeMap::from([("workload".into(), cgroup.path().to_path_buf())]);
        // Empty Docker/containerd installation, and the two runtime views
        // of a workload with no local quota.
        for rows in [
            &[][..],
            &[(
                "workload",
                "us-docker.pkg.dev/e2b-artifacts/embed/node-e2b:latest",
            )][..],
            &[("workload", "ubuntu:latest")][..],
        ] {
            let inventory = assemble_inventory(
                seen.clone(),
                [
                    (RuntimeArea::Docker, probe(runtime(rows, Some(GIB)))),
                    (RuntimeArea::Podman, probe(Ok(None))),
                    (RuntimeArea::Containerd, probe(runtime(rows, None))),
                ],
                &groups,
                false,
                None,
                &mut errors,
            );
            assert!(errors.0.is_empty(), "{:?}", errors.0);
            assert!(!inventory.partial);
            let find = |kind| {
                inventory
                    .existing
                    .iter()
                    .find(|row| row["kind"] == kind)
                    .unwrap()
            };
            assert_eq!(find("firecracker")["running"], 1);
            assert_eq!(find("firecracker")["stopped"], Value::Null);
            assert_eq!(find("containerd")["disk_gib"], Value::Null);
            assert_eq!(find("containerd")["version"], Value::Null);
            if !rows.is_empty() {
                assert_eq!(find("docker")["vcpus"], Value::Null);
                assert_eq!(find("docker")["memory_mib"], Value::Null);
            }
            if rows
                .iter()
                .any(|(_, image)| image.contains("/e2b-artifacts/"))
            {
                assert_eq!(find("e2b")["version"], Value::Null);
                assert_eq!(find("e2b")["disk_gib"], Value::Null);
            }
        }
    }

    #[tokio::test]
    async fn inventory_reports_attempted_failures_by_source() {
        let mut seen = Observed::new();
        seen.entry("docker").or_default().observe("unit", true);
        let denied = RuntimeArea::Docker.read_failure(
            io::ErrorKind::PermissionDenied.into(),
            RuntimeArea::Docker.issue(RuntimeIssue::ContainerListUnavailable),
        );
        let ctr_failed = RuntimeArea::Containerd.read_failure(
            io::ErrorKind::Other.into(),
            LocalIssue::TaskListUnavailable.into(),
        );
        assert_eq!(denied.pair(), ("docker", "runtime_socket_access_denied"));
        assert_eq!(ctr_failed.pair(), ("containerd", "task_list_unavailable"));
        let mut errors = Errors::default();
        assemble_inventory(
            seen.clone(),
            [
                (RuntimeArea::Docker, probe(Err(denied))),
                (RuntimeArea::Podman, probe(Ok(None))),
                (RuntimeArea::Containerd, probe(Err(ctr_failed))),
            ],
            &BTreeMap::new(),
            false,
            None,
            &mut errors,
        );
        assert_eq!(errors.0, BTreeSet::from([denied.pair(), ctr_failed.pair()]));

        let mut errors = Errors::default();
        let stopped = docker_compatible(DOCKER, false, true).await;
        let cgroup = tempfile::tempdir().unwrap();
        fs::write(cgroup.path().join("cpu.max"), "max 100000\n").unwrap();
        fs::write(cgroup.path().join("memory.max"), "invalid\n").unwrap();
        let groups = BTreeMap::from([("workload".into(), cgroup.path().to_path_buf())]);
        let mut list = runtime(
            &[("workload", "ubuntu:latest"), ("missing", "ubuntu:latest")],
            None,
        )
        .unwrap()
        .unwrap();
        list.partial = true;
        list.issues
            .insert(RuntimeArea::Containerd.issue(RuntimeIssue::ImageListTruncated));
        let inventory = assemble_inventory(
            seen,
            [
                (RuntimeArea::Docker, probe(stopped)),
                (RuntimeArea::Podman, probe(Ok(None))),
                (RuntimeArea::Containerd, probe(Ok(Some(list)))),
            ],
            &groups,
            false,
            None,
            &mut errors,
        );
        assert!(inventory.partial);
        assert_eq!(inventory.workloads[0]["count"], 2);
        assert_eq!(
            errors.0,
            BTreeSet::from([
                ("docker", "service_not_running"),
                ("containerd", "image_list_truncated"),
                ("containerd", "container_cgroup_unavailable"),
                ("containerd", "memory_limit_unavailable"),
            ])
        );
    }

    #[test]
    fn keeps_a_bounded_partial_inventory() {
        let prefix = br#"[{"Id":"first","RepoTags":["example/image:tag"],"Size":32}, {"Id":"half"#;
        let (items, partial) = decode_list::<Image>(prefix, true).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "first");
        assert!(partial);
        assert!(decode_list::<Image>(prefix, false).is_err());
        let namespaces = (0..15)
            .map(|index| format!("ns{index}\n"))
            .collect::<String>();
        let (first, partial) = limited_namespaces(&namespaces);
        assert_eq!(first.len(), 12);
        assert_eq!(first[11], "ns11");
        assert!(partial);
    }

    #[test]
    fn request_lists_are_read_only() {
        assert_eq!(api_minor(Some("1.52")), Some(52));
        assert_eq!(api_minor(Some("1.40")), Some(40));
        assert_eq!(api_minor(Some("1.52/containers/create")), None);
        assert_eq!(api_minor(Some("1.39")), None);
        assert_eq!(
            HTTP_REQUESTS,
            ["/version", "/containers/json?all=1", "/images/json?all=1"]
        );
        assert_eq!(
            CTR_REQUESTS,
            [
                &["version"][..],
                &["namespaces", "list", "--quiet"],
                &["containers", "list"],
                &["tasks", "list"],
                &["images", "list", "--quiet"],
            ]
        );
    }

    #[test]
    fn package_versions_allow_repack_suffixes_and_dates_without_widening_image_tags() {
        for (raw, expected) in [
            ("8.2.2+ds", "8.2.2"),
            ("4.9.3+ds1", "4.9.3"),
            ("20240807.0", "20240807.0"),
            ("1:8.2.2+dfsg.2-1ubuntu1", "8.2.2"),
            ("20240807.0+dfsg1-2", "20240807.0"),
        ] {
            assert_eq!(package_version(raw).as_deref(), Some(expected), "{raw}");
            if !raw.contains(':') {
                assert_eq!(
                    visible_image_name(&format!("ubuntu:{raw}")).as_deref(),
                    Some("ubuntu")
                );
            }
        }
        assert_eq!(
            visible_image_name("ubuntu:8.2.2").as_deref(),
            Some("ubuntu:8.2.2")
        );
        for raw in [
            "8.2.2+dssecret",
            "8.2.2+dfsg..1",
            "8.2.2+build",
            "host:8.2.2",
            "20249907.0",
            "20240800.0",
            "192.0.2.10",
        ] {
            assert_eq!(package_version(raw), None, "{raw}");
        }
    }

    #[test]
    fn list_parser_discards_unapproved_fields() {
        let raw = br#"[{"Id":"container-id","Image":"daytonaio/daytona-runner:0.190.0","ImageID":"sha256:fixture","State":"running","Command":"SECRET_COMMAND","Env":["SECRET_ENV"],"Names":["SECRET_NAME"],"Labels":{"planted":"SECRET_LABEL"},"Mounts":[{"Source":"SECRET_VOLUME"}],"Ports":[{"IP":"SECRET_ADDRESS"}]}]"#;
        let items: Vec<Container> = serde_json::from_slice(raw).unwrap();
        let item = &items[0];
        assert_eq!(
            (&*item.id, &*item.image_id, &*item.state),
            ("container-id", "sha256:fixture", "running")
        );
        assert_eq!(
            image_product(&item.image),
            Some(("daytona", Some("0.190.0".into())))
        );
        assert_eq!(
            image_product("us-docker.pkg.dev/e2b-artifacts/embed/node-e2b:v0.32"),
            Some(("e2b", Some("v0.32".into())))
        );
        assert_eq!(
            image_product("example.invalid/daytonaio/daytona-runner:latest"),
            None
        );
        assert_eq!(image_product("daytonaio/daytona-runner-like:latest"), None);
        assert!(serde_json::from_slice::<Vec<Container>>(b"[{}]").is_err());
        assert!(visible_image_name("registry.example/image:\nsecret").is_none());
        assert!(visible_image_name(&"x".repeat(1024 * 1024)).is_none());
        assert_ne!(
            super::super::aliases::image(b"host-a", "example/image:latest"),
            super::super::aliases::image(b"host-b", "example/image:latest")
        );
    }

    fn inventory_with_image_names(
        names: &[&str],
        hide: bool,
        key: Option<&[u8]>,
        errors: &mut Errors,
    ) -> Inventory {
        let mut docker = runtime(&[("workload", "ubuntu:latest")], Some(2 * MIB))
            .unwrap()
            .unwrap();
        docker.containers[0].state = "exited".into();
        docker.images[0].repo_tags = Some(names.iter().map(|name| (*name).to_owned()).collect());
        assemble_inventory(
            Observed::new(),
            [
                (RuntimeArea::Docker, probe(Ok(Some(docker)))),
                (RuntimeArea::Podman, probe(Ok(None))),
                (RuntimeArea::Containerd, probe(Ok(None))),
            ],
            &BTreeMap::new(),
            hide,
            key,
            errors,
        )
    }

    #[test]
    fn address_names_keep_the_full_image_row_under_the_hide_mode_alias() {
        let names = [
            "example/image:192.0.2.10",
            "example/ff:2001:db8:0:0:0:0:0:1",
            "example/ff:02:11:22:33:44:55",
            "example/image:02-11-22-33-44-55",
        ];
        let key = Some(b"fixture-key".as_slice());
        let mut errors = Errors::default();
        let redacted = inventory_with_image_names(&names, false, key, &mut errors);
        let hidden = inventory_with_image_names(&names, true, key, &mut errors);
        assert!(errors.0.is_empty());
        assert!(!redacted.partial);
        assert_eq!(redacted.images, hidden.images);
        assert_eq!(redacted.images.len(), names.len());
        for (name, row) in names.iter().zip(&redacted.images) {
            let alias = super::super::aliases::image(b"fixture-key", name);
            let hex = alias.strip_prefix("image-").unwrap();
            assert_eq!(hex.len(), 24);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            assert_eq!(
                *row,
                json!({"name":alias,"runtime":"docker","size_mib":2.0,"containers":1})
            );
        }
    }

    #[test]
    fn normal_image_name_does_not_need_the_alias_key() {
        let mut errors = Errors::default();
        let inventory = inventory_with_image_names(
            &["ubuntu:stable", "docker.io/library/nginx"],
            false,
            None,
            &mut errors,
        );
        assert_eq!(inventory.images[0]["name"], "ubuntu:stable");
        assert_eq!(inventory.images[1]["name"], "docker.io/library/nginx");
        assert!(errors.0.is_empty());
    }

    #[test]
    fn missing_alias_key_omits_only_rows_that_require_aliases() {
        let names = ["ubuntu:stable", "private.invalid/image:192.0.2.10"];
        for hide in [false, true] {
            let mut errors = Errors::default();
            let inventory = inventory_with_image_names(&names, hide, None, &mut errors);
            assert_eq!(
                errors.0,
                BTreeSet::from([("images", "image_alias_key_unavailable")])
            );
            assert_eq!(inventory.images.len(), usize::from(!hide));
            if !hide {
                assert_eq!(inventory.images[0]["name"], names[0]);
            }
        }
    }

    #[test]
    fn cgroup_limits_preserve_unbounded_facts_and_independent_reads() {
        let temp = tempfile::tempdir().unwrap();
        let cpu = temp.path().join("cpu.max");
        let memory = temp.path().join("memory.max");
        fs::write(&cpu, "max 100000\n").unwrap();
        fs::write(&memory, "2147483648\n").unwrap();
        let limits = cgroup_limits(temp.path());
        assert_eq!(
            limits,
            CgroupLimits {
                cpu: Limit::Unlimited,
                memory: Limit::Value(2048)
            }
        );
        assert_eq!(limits.cpu.value(), None);
        assert_eq!(limits.cpu.add(Limit::Value(1000)), Limit::Unlimited);
        fs::write(&memory, "max\n").unwrap();
        assert_eq!(cgroup_limits(temp.path()).memory, Limit::Unlimited);
        fs::remove_file(&cpu).unwrap();
        let limits = cgroup_limits(temp.path());
        assert_eq!(
            limits,
            CgroupLimits {
                cpu: Limit::Unknown,
                memory: Limit::Unlimited
            }
        );
        assert_eq!(limits.cpu.add(Limit::Unlimited), Limit::Unknown);
    }

    #[test]
    fn parses_cgroup_package_and_containerd_metadata() {
        assert_eq!(cpu_limit("150000 100000\n"), Some(Limit::Value(1500)));
        assert_eq!(cpu_limit("max 100000\n"), Some(Limit::Unlimited));
        assert_eq!(cpu_limit("150000 0\n"), None);
        assert_eq!(cpu_limit("18446744073709551615 1\n"), None);
        assert_eq!(
            cgroup_id(&format!("docker-{}.scope", "a".repeat(64))),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(cgroup_id("../secret"), None);
        let packages = packages("podman:amd64\tii \t5.4.2+ds1-2\nold\trc \t1.2.3\n");
        assert_eq!(packages.get("podman"), Some(&"5.4.2+ds1-2"));
        assert!(!packages.contains_key("old"));
        let (tasks, unknown) =
            parse_ctr_tasks("TASK        PID    STATUS\nfixture     1469   RUNNING\n").unwrap();
        assert!(!unknown);
        assert_eq!(tasks.get("fixture"), Some(&"RUNNING"));
        assert!(parse_ctr_tasks("TASK PID STATUS\n../bad 123 RUNNING\n").is_err());
    }
}
