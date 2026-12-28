use super::{Errors, GIB, MIB, TOOL_BYTES, error_code, label, read, tool};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
}

#[derive(Default)]
struct Evidence {
    version: Option<String>,
    sources: BTreeSet<&'static str>,
    certain: bool,
    running: Option<u64>,
    stopped: Option<u64>,
    usage: Option<(u64, u64)>,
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
    version: String,
    #[serde(rename = "ApiVersion")]
    api_version: Option<String>,
}

type RuntimeList = (Option<String>, Vec<Container>, Vec<Image>);

pub(super) async fn collect(hide: bool, errors: &mut Errors) -> Inventory {
    let mut result = Inventory::default();
    let mut seen = Observed::new();
    let mut sizes = Sizing::new();
    let salt = if hide {
        errors.fact("images", machine_id())
    } else {
        None
    };
    local_evidence(&mut seen, errors).await;
    let docker_running = seen
        .get("docker")
        .is_some_and(|e| e.sources.contains("process_name"));
    let podman_running = service_running("podman");
    let (docker, podman, containerd) = tokio::join!(
        docker_compatible(DOCKER, docker_running),
        docker_compatible(PODMAN, podman_running),
        containerd(),
    );
    for (kind, running) in [("docker", docker_running), ("podman", podman_running)] {
        if seen.contains_key(kind) && !running {
            errors.add(kind, "service_not_running");
        }
    }
    let groups = cgroups(errors);
    for (kind, inventory) in [
        ("docker", docker),
        ("podman", podman),
        ("containerd", containerd),
    ] {
        let (version, containers, images) = match inventory {
            Ok(Some(value)) => value,
            Ok(None) => {
                if seen.contains_key(kind) {
                    errors.add(kind, "runtime_socket_unavailable");
                }
                continue;
            }
            Err(error) => {
                seen.entry(kind)
                    .or_default()
                    .observe("runtime_socket", true);
                errors.add(kind, error_code(&error));
                continue;
            }
        };
        let entry = seen.entry(kind).or_default();
        entry.observe("runtime_socket", true);
        if let Some(version) = version {
            entry.version = Some(version);
        }
        let active = containers.iter().filter(|c| running(&c.state)).count() as u64;
        entry.running = Some(active);
        entry.stopped = Some(containers.len() as u64 - active);

        let mut image_counts = BTreeMap::new();
        let mut totals = Some((0_u64, 0_u64));
        for container in &containers {
            *image_counts
                .entry(container.image_id.as_str())
                .or_insert(0_u64) += 1;
            let active = running(&container.state);
            let limit = active
                .then(|| {
                    groups
                        .get(&container.id)
                        .and_then(|path| cgroup_limit(path))
                })
                .flatten();
            if let Some((product, tag)) = image_product(&container.image) {
                let entry = seen.entry(product).or_default();
                entry.observe("container_image", true);
                entry.version = entry.version.take().or(tag);
                let counter = if active {
                    &mut entry.running
                } else {
                    &mut entry.stopped
                };
                *counter = Some(counter.unwrap_or(0) + 1);
            }
            if active {
                let (cpu, mem) = if let Some((cpu, mem)) = limit {
                    (Some(cpu), Some(mem))
                } else {
                    errors.add(kind, "cgroup_limit_unavailable");
                    (None, None)
                };
                totals = totals
                    .zip(limit)
                    .map(|((cpu, memory), (more_cpu, more_memory))| {
                        (
                            cpu.saturating_add(more_cpu),
                            memory.saturating_add(more_memory),
                        )
                    });
                *sizes.entry((kind, cpu, mem)).or_default() += 1;
            }
        }
        let entry = seen.get_mut(kind).expect("seen runtime");
        entry.usage = totals;
        entry.size = images
            .iter()
            .try_fold(0_u64, |acc, image| Some(acc.saturating_add(image.size?)))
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
                if hide && salt.is_none() {
                    continue;
                }
                let Some(name) = image_name(name, salt.as_deref()) else {
                    errors.add("images", "image_name_redacted");
                    continue;
                };
                if result.images.len() == 500 {
                    result.images_truncated = true;
                    continue;
                }
                result.images.push(json!({
                    "name":name,"runtime":kind,
                    "size_mib":image.size.map(|size| size as f64 / MIB as f64),
                    "containers": image_counts.get(image.id.as_str()).copied().unwrap_or(0),
                }));
            }
        }
    }
    for (kind, e) in seen {
        if e.version.is_none()
            || e.running.is_none()
            || e.stopped.is_none()
            || e.usage.is_none()
            || e.size.is_none()
        {
            errors.add(kind, "inventory_facts_unavailable");
        }
        result.existing.push(json!({
            "kind":kind, "version":e.version, "confidence":if e.certain {"certain"} else {"likely"},
            "evidence":e.sources, "running":e.running, "stopped":e.stopped,
            "vcpus":e.usage.map(|(cpu,_)|cpu as f64 / 1000.0),
            "memory_mib":e.usage.map(|(_,memory)|memory), "disk_gib":e.size,
        }));
    }
    result.workloads_truncated = sizes.len() > 200;
    result.workloads = sizes.into_iter().take(200).map(|((kind, cpu, memory), count)|
        json!({"kind":kind,"vcpu":cpu.map(|cpu|cpu as f64 / 1000.0),"memory_mib":memory,"count":count})
    ).collect();
    result
}

fn running(state: &str) -> bool {
    matches!(
        state,
        "running" | "paused" | "restarting" | "RUNNING" | "PAUSED"
    )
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

fn image_name(name: &str, salt: Option<&str>) -> Option<String> {
    if name.is_empty()
        || name.len() > 256
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:-@[]".contains(&b))
    {
        return None;
    }
    match salt {
        Some(salt) => {
            let mut hash = Sha256::new();
            hash.update(b"paperplanes.image-label.v1\0");
            hash.update(salt.as_bytes());
            hash.update(b"\0");
            hash.update(name.as_bytes());
            Some(format!("image-{}", hex::encode(&hash.finalize()[..12])))
        }
        None => label(name),
    }
}

fn image_product(image: &str) -> Option<(&'static str, Option<String>)> {
    if image.len() > 256 {
        return None;
    }
    let normalized = image.strip_prefix("docker.io/").unwrap_or(image);
    let name = normalized.split('@').next()?;
    let (repo, tag) = name
        .rsplit_once(':')
        .filter(|(_, tag)| !tag.contains('/'))
        .unwrap_or((name, ""));
    let kind = match repo {
        "us-docker.pkg.dev/e2b-artifacts/embed/node-e2b"
        | "us-docker.pkg.dev/e2b-artifacts/embed/tools"
        | "us-docker.pkg.dev/e2b-artifacts/api/api"
        | "us-docker.pkg.dev/e2b-artifacts/client-proxy/client-proxy" => "e2b",
        "daytonaio/daytona-api" | "daytonaio/daytona-runner" | "daytonaio/daytona-proxy" => {
            "daytona"
        }
        _ => return None,
    };
    let tag = (tag != "latest").then(|| label(tag)).flatten();
    Some((kind, tag))
}

async fn socket_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    index: usize,
    api_minor: Option<u16>,
) -> io::Result<T> {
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
        if raw.len().saturating_add(chunk.len()) > TOOL_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        raw.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&raw).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

fn request_error(error: reqwest::Error) -> io::Error {
    io::Error::from(if error.is_timeout() {
        io::ErrorKind::TimedOut
    } else {
        io::ErrorKind::Other
    })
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

async fn docker_compatible(socket: &'static str, running: bool) -> io::Result<Option<RuntimeList>> {
    if !running || !is_socket(socket)? {
        return Ok(None);
    }
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(request_error)?;
    let version = socket_json::<Version>(&client, 0, None).await?;
    let minor = if socket == PODMAN {
        40
    } else {
        api_minor(version.api_version.as_deref()).ok_or(io::ErrorKind::InvalidData)?
    };
    let (containers, images) = tokio::try_join!(
        socket_json::<Vec<Container>>(&client, 1, Some(minor)),
        socket_json::<Vec<Image>>(&client, 2, Some(minor)),
    )?;
    if containers.len() > 4096 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(Some((label(&version.version), containers, images)))
}

fn api_minor(version: Option<&str>) -> Option<u16> {
    let minor = version?.strip_prefix("1.")?;
    if minor.len() > 3 || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    minor.parse::<u16>().ok().filter(|number| *number >= 40)
}

async fn ctr(index: usize, namespace: Option<&str>) -> io::Result<String> {
    let mut command = vec!["--address", CONTAINERD];
    if let Some(namespace) = namespace {
        command.extend(["--namespace", namespace]);
    }
    command.extend_from_slice(CTR_REQUESTS[index]);
    let (ok, out) = tool("/usr/bin/ctr", &command).await?;
    if !ok {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    String::from_utf8(out).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

async fn containerd() -> io::Result<Option<RuntimeList>> {
    if !is_socket(CONTAINERD)? {
        return Ok(None);
    }
    let (version, namespaces) = tokio::try_join!(ctr(0, None), ctr(1, None))?;
    let version = version.split_once("Server:").and_then(|(_, server)| {
        server.lines().find_map(|line| {
            line.trim()
                .strip_prefix("Version:")
                .and_then(|value| label(value.trim()))
        })
    });
    let mut listed_containers = Vec::new();
    let mut listed_images = Vec::new();
    for (index, namespace) in namespaces.lines().enumerate() {
        if index >= 12 || !pilot_proto::valid_identifier(namespace) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let (containers, tasks, images) = tokio::try_join!(
            ctr(2, Some(namespace)),
            ctr(3, Some(namespace)),
            ctr(4, Some(namespace)),
        )?;
        let tasks = parse_ctr_tasks(&tasks)?;
        for line in containers.lines().skip(1) {
            let mut columns = line.split_ascii_whitespace();
            let id = columns.next().ok_or(io::ErrorKind::InvalidData)?;
            let image = columns.next().ok_or(io::ErrorKind::InvalidData)?;
            if listed_containers.len() >= 4096 || !pilot_proto::valid_identifier(id) {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            listed_containers.push(Container {
                id: id.to_owned(),
                image: image.to_owned(),
                image_id: image.to_owned(),
                state: tasks.get(id).copied().unwrap_or("STOPPED").to_owned(),
            });
        }
        for name in images.lines().take(501) {
            listed_images.push(Image {
                id: name.to_owned(),
                repo_tags: Some(vec![name.to_owned()]),
                size: None,
            });
        }
    }
    Ok(Some((version, listed_containers, listed_images)))
}

fn parse_ctr_tasks(text: &str) -> io::Result<BTreeMap<&str, &str>> {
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
            let state = columns.next().ok_or(io::ErrorKind::InvalidData)?;
            Ok((id, state))
        })
        .collect()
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
    if let Some((true, bytes)) = errors.read("inventory", package_rows) {
        if let Ok(raw) = std::str::from_utf8(&bytes) {
            let records = packages(raw);
            for (kind, package) in PACKAGES {
                if let Some(version) = records.get(package) {
                    let entry = seen.entry(kind).or_default();
                    entry.observe("package", true);
                    entry.version = entry.version.take().or_else(|| label(version));
                }
            }
        } else {
            errors.add("inventory", "invalid_package_inventory");
        }
    } else {
        errors.add("inventory", "package_inventory_unavailable");
    }

    let mut orchestrator = false;
    let Some(processes) = errors.read("inventory", fs::read_dir("/proc")) else {
        return;
    };
    for (index, entry) in processes.enumerate() {
        if index >= 16384 {
            errors.add("inventory", "process_inventory_truncated");
            break;
        }
        let Some(entry) = errors.read("inventory", entry) else {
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
            Err(error) => errors.add("inventory", error_code(&error)),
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

fn cgroups(errors: &mut Errors) -> BTreeMap<String, PathBuf> {
    let mut result = BTreeMap::new();
    let mut directories = vec![(PathBuf::from("/sys/fs/cgroup"), 0)];
    let mut visited = 0;
    while let Some((path, depth)) = directories.pop() {
        let Some(entries) = errors.read("inventory", fs::read_dir(path)) else {
            continue;
        };
        for entry in entries {
            visited += 1;
            if visited > 32768 {
                errors.add("inventory", "cgroup_inventory_truncated");
                return result;
            }
            let Some(entry) = errors.read("inventory", entry) else {
                continue;
            };
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            if let Some(id) = entry.file_name().to_str().and_then(cgroup_id) {
                result.entry(id.to_owned()).or_insert_with(|| entry.path());
            }
            if depth < 12 {
                directories.push((entry.path(), depth + 1));
            }
        }
    }
    result
}

fn cgroup_limit(path: &Path) -> Option<(u64, u64)> {
    let cpu = read(path.join("cpu.max"), 128).ok()?;
    let mem = read(path.join("memory.max"), 128).ok()?;
    parse_limits(&cpu, &mem)
}

fn parse_limits(cpu: &str, memory: &str) -> Option<(u64, u64)> {
    let mut parts = cpu.split_ascii_whitespace();
    let quota: u64 = parts.next()?.parse().ok()?;
    let period: u64 = parts.next()?.parse().ok()?;
    let memory: u64 = memory.trim().parse().ok()?;
    let milli = quota.checked_mul(1000)?.checked_div(period)?;
    (parts.next().is_none() && milli > 0).then_some((milli, memory / MIB))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(image_name("registry.example/image:\nsecret", Some("salt")).is_none());
        assert!(image_name(&"x".repeat(1024 * 1024), None).is_none());
        assert_eq!(
            image_name("example/image:latest", Some("host-a")),
            image_name("example/image:latest", Some("host-a"))
        );
        assert_ne!(
            image_name("example/image:latest", Some("host-a")),
            image_name("example/image:latest", Some("host-b"))
        );
    }

    #[test]
    fn parses_cgroup_package_and_containerd_metadata() {
        assert_eq!(
            parse_limits("150000 100000\n", "2147483648\n"),
            Some((1500, 2048))
        );
        assert_eq!(parse_limits("max 100000\n", "max\n"), None);
        assert_eq!(parse_limits("150000 0\n", "2147483648\n"), None);
        assert_eq!(parse_limits("18446744073709551615 1\n", "1\n"), None);
        assert_eq!(
            cgroup_id(&format!("docker-{}.scope", "a".repeat(64))),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(cgroup_id("../secret"), None);
        let packages = packages("podman:amd64\tii \t5.4.2+ds1-2\nold\trc \t1.2.3\n");
        assert_eq!(packages.get("podman"), Some(&"5.4.2+ds1-2"));
        assert!(!packages.contains_key("old"));
        let tasks =
            parse_ctr_tasks("TASK        PID    STATUS\nfixture     1469   RUNNING\n").unwrap();
        assert_eq!(tasks.get("fixture"), Some(&"RUNNING"));
        assert!(parse_ctr_tasks("TASK PID STATUS\n../bad 123 RUNNING\n").is_err());
    }
}
