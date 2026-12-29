//! Public display values for assessment reports.

const DOCKER_LIBRARY: &[&str] = &[
    "alpine",
    "busybox",
    "caddy",
    "debian",
    "docker",
    "eclipse-temurin",
    "golang",
    "haproxy",
    "hello-world",
    "httpd",
    "mariadb",
    "memcached",
    "mongo",
    "mysql",
    "nginx",
    "node",
    "postgres",
    "python",
    "rabbitmq",
    "redis",
    "registry",
    "ruby",
    "rust",
    "traefik",
    "ubuntu",
    "wordpress",
];

const E2B: &[&str] = &[
    "e2b-artifacts/embed/node-e2b",
    "e2b-artifacts/embed/tools",
    "e2b-artifacts/api/api",
    "e2b-artifacts/client-proxy/client-proxy",
];
const DAYTONA: &[&str] = &[
    "daytonaio/daytona-api",
    "daytonaio/daytona-runner",
    "daytonaio/daytona-proxy",
];

const VARIANTS: &[&str] = &[
    "alpine", "bookworm", "bullseye", "debian", "dev", "jammy", "noble", "slim", "trixie",
];

pub(super) fn version(input: &str) -> Option<&str> {
    numeric_version(input, |major| decimal(major, 2))
}

pub(super) fn dated_version(input: &str) -> Option<&str> {
    numeric_version(input, |major| {
        decimal(major, 8)
            && major.len() == 8
            && major.starts_with("20")
            && ("01"..="12").contains(&&major[4..6])
            && ("01"..="31").contains(&&major[6..8])
    })
}

fn decimal(part: &str, max: usize) -> bool {
    !part.is_empty() && part.len() <= max && part.bytes().all(|b| b.is_ascii_digit())
}

fn numeric_version(input: &str, valid_major: impl FnOnce(&str) -> bool) -> Option<&str> {
    let number = input.strip_prefix('v').unwrap_or(input);
    let mut parts = number.split('.');
    (valid_major(parts.next()?) && parts.clone().count() <= 2 && parts.all(|part| decimal(part, 3)))
        .then_some(input)
}

fn public_tag(tag: &str) -> Option<&str> {
    if matches!(tag, "latest" | "stable" | "lts") || VARIANTS.contains(&tag) {
        return Some(tag);
    }
    let (number, variant) = tag
        .split_once('-')
        .map_or((tag, None), |(number, variant)| (number, Some(variant)));
    version(number)?;
    variant
        .is_none_or(|variant| VARIANTS.contains(&variant))
        .then_some(tag)
}

fn image_reference(name: &str) -> Option<(&str, Option<&str>)> {
    if name.is_empty() || name.len() > 256 {
        return None;
    }
    let reference = if let Some((reference, digest)) = name.split_once('@') {
        let (algorithm, value) = digest.split_once(':')?;
        let width = match algorithm {
            "sha256" => 64,
            "sha512" => 128,
            _ => return None,
        };
        if value.len() != width
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        reference
    } else {
        name
    };
    let leaf = reference.rsplit('/').next()?;
    if let Some(index) = leaf.find(':') {
        let (repository, suffix) = reference.split_at(reference.len() - leaf.len() + index);
        Some((repository, suffix.strip_prefix(':')))
    } else {
        Some((reference, None))
    }
}

fn public_repository(repository: &str) -> bool {
    let (registry, path) = repository
        .split_once('/')
        .filter(|(host, _)| host.contains('.') || host.contains(':') || *host == "localhost")
        .unwrap_or(("docker.io", repository));
    match registry {
        "docker.io" => {
            DOCKER_LIBRARY.contains(&path.strip_prefix("library/").unwrap_or(path))
                || DAYTONA.contains(&path)
                || matches!(
                    path,
                    "grafana/grafana" | "prom/prometheus" | "minio/minio" | "bitnami/redis"
                )
        }
        "ghcr.io" => matches!(
            path,
            "actions/runner"
                | "astral-sh/uv"
                | "goauthentik/server"
                | "home-assistant/home-assistant"
                | "open-webui/open-webui"
        ),
        "quay.io" => matches!(
            path,
            "argoproj/argocd"
                | "coreos/etcd"
                | "keycloak/keycloak"
                | "prometheus/prometheus"
                | "jupyter/base-notebook"
        ),
        "public.ecr.aws" => {
            path.strip_prefix("docker/library/")
                .is_some_and(|image| DOCKER_LIBRARY.contains(&image))
                || matches!(
                    path,
                    "amazonlinux/amazonlinux" | "aws-cli/aws-cli" | "lambda/python"
                )
        }
        "registry.k8s.io" => matches!(
            path,
            "pause"
                | "coredns/coredns"
                | "etcd"
                | "kube-apiserver"
                | "kube-controller-manager"
                | "kube-proxy"
                | "kube-scheduler"
        ),
        "gcr.io" => matches!(
            path,
            "distroless/static"
                | "distroless/static-debian12"
                | "distroless/base"
                | "distroless/base-debian12"
                | "distroless/cc"
                | "distroless/java17-debian12"
                | "distroless/nodejs22-debian12"
                | "distroless/python3-debian12"
        ),
        "mcr.microsoft.com" => matches!(
            path,
            "azure-cli"
                | "dotnet/aspnet"
                | "dotnet/runtime"
                | "dotnet/runtime-deps"
                | "dotnet/sdk"
                | "oss/kubernetes/pause"
                | "windows/nanoserver"
        ),
        "us-docker.pkg.dev" => E2B.contains(&path),
        _ => false,
    }
}

pub(super) fn visible_image_name(name: &str) -> Option<String> {
    let (repository, tag) = image_reference(name)?;
    if !public_repository(repository) {
        return None;
    }
    Some(match tag.and_then(public_tag) {
        Some(tag) => format!("{repository}:{tag}"),
        None => repository.to_owned(),
    })
}

pub(super) fn image_product(name: &str) -> Option<(&'static str, Option<String>)> {
    let (repository, tag) = image_reference(name)?;
    let kind = if DAYTONA.contains(&repository.strip_prefix("docker.io/").unwrap_or(repository)) {
        "daytona"
    } else if repository
        .strip_prefix("us-docker.pkg.dev/")
        .is_some_and(|path| E2B.contains(&path))
    {
        "e2b"
    } else {
        return None;
    };
    Some((kind, tag.and_then(version).map(str::to_owned)))
}

#[cfg(test)]
pub(super) fn generated_addresses(entropy: u64) -> Vec<String> {
    let bytes = entropy.to_be_bytes();
    let octets = bytes[..4].iter().map(u8::to_string).collect::<Vec<_>>();
    let mac = bytes[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>();
    let ipv6 =
        std::net::Ipv6Addr::from((u128::from(entropy) << 64) | u128::from(entropy.rotate_left(17)))
            .segments()
            .iter()
            .map(|part| format!("{part:x}"))
            .collect::<Vec<_>>();
    let mut values = Vec::new();
    for separator in [".", "-", "_", ":", "", " "] {
        values.extend([
            octets.join(separator),
            mac.join(separator),
            ipv6.join(separator),
        ]);
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_image_names_use_the_public_repository_and_tag_catalogues() {
        let digest = "a".repeat(64);
        let pinned = format!("ubuntu:24.04@sha256:{digest}");
        let cases: [(&str, Option<&str>); 41] = [
            ("ubuntu", Some("ubuntu")),
            ("ubuntu:24.04", Some("ubuntu:24.04")),
            (
                "docker.io/library/ubuntu:24.04",
                Some("docker.io/library/ubuntu:24.04"),
            ),
            ("library/nginx:alpine", Some("library/nginx:alpine")),
            (
                "docker.io/library/redis:7.2.1",
                Some("docker.io/library/redis:7.2.1"),
            ),
            ("postgres:16-bookworm", Some("postgres:16-bookworm")),
            ("nginx:stable", Some("nginx:stable")),
            ("busybox:latest", Some("busybox:latest")),
            (
                "ghcr.io/astral-sh/uv:0.8.5",
                Some("ghcr.io/astral-sh/uv:0.8.5"),
            ),
            (
                "quay.io/keycloak/keycloak:26.4",
                Some("quay.io/keycloak/keycloak:26.4"),
            ),
            (
                "public.ecr.aws/docker/library/node:22-slim",
                Some("public.ecr.aws/docker/library/node:22-slim"),
            ),
            (
                "registry.k8s.io/pause:3.10",
                Some("registry.k8s.io/pause:3.10"),
            ),
            (
                "gcr.io/distroless/static-debian12:latest",
                Some("gcr.io/distroless/static-debian12:latest"),
            ),
            (
                "mcr.microsoft.com/dotnet/aspnet:8.0",
                Some("mcr.microsoft.com/dotnet/aspnet:8.0"),
            ),
            (
                "us-docker.pkg.dev/e2b-artifacts/embed/node-e2b:v0.32",
                Some("us-docker.pkg.dev/e2b-artifacts/embed/node-e2b:v0.32"),
            ),
            (
                "docker.io/daytonaio/daytona-api:0.190.0",
                Some("docker.io/daytonaio/daytona-api:0.190.0"),
            ),
            (&pinned, Some("ubuntu:24.04")),
            ("ubuntu:192.0.2.10", Some("ubuntu")),
            ("ubuntu:192-0-2-10", Some("ubuntu")),
            ("ubuntu:192_0_2_10", Some("ubuntu")),
            ("ubuntu:ip-192-0-2-10", Some("ubuntu")),
            ("ubuntu:2001:db8::1", Some("ubuntu")),
            ("ubuntu:prefix_2001-db8-ffff-0000", Some("ubuntu")),
            ("ubuntu:prefix-02-00-00-00-00-01-suffix", Some("ubuntu")),
            ("ubuntu:tag_0200.0000.0001_suffix", Some("ubuntu")),
            ("ubuntu:prefix_02_00_00_00_00_01", Some("ubuntu")),
            ("ubuntu:prefix020000000001suffix", Some("ubuntu")),
            ("ubuntu:deadbeefcafeaf01", Some("ubuntu")),
            ("ubuntu:tok_f1xtureA5sY9lnSQxgCe0", Some("ubuntu")),
            ("ubuntu:1.2.3-f1xtureA5sY9lnSQxgCe0", Some("ubuntu")),
            ("ghcr.io/astral-sh/uv_token_fixture:latest", None),
            ("docker.io/192-0-2-10/nginx:latest", None),
            ("quay.io/keycloak/keycloak-020000000001:latest", None),
            ("docker.io/enx020000000001/ubuntu:latest", None),
            ("nginx:password@ghcr.io/astral-sh/uv:latest", None),
            ("https://docker.io/library/ubuntu:latest", None),
            ("docker.io:443/library/ubuntu:latest", None),
            ("registry.example.invalid:5000/team/nginx:latest", None),
            ("private-registry.example.invalid/team/ubuntu", None),
            ("ubuntu\n:24.04", None),
            ("image-0123456789abcdef01234567", None),
        ];
        for (raw, expected) in cases {
            assert_eq!(visible_image_name(raw).as_deref(), expected, "{raw}");
        }
        assert_eq!(
            image_product("us-docker.pkg.dev/e2b-artifacts/embed/node-e2b:2001:db8::1"),
            Some(("e2b", None))
        );
        assert_eq!(image_product("quay.io/daytonaio/daytona-api:latest"), None);
        assert_eq!(
            image_product("daytonaio/daytona-api:tok_fixture"),
            Some(("daytona", None))
        );
    }

    #[test]
    fn generated_address_and_token_values_never_appear_in_clear_names() {
        let mut entropy = 0x95a4_28cd_4afe_2e13_u64;
        for _ in 0..128 {
            entropy = entropy.wrapping_mul(6364136223846793005).wrapping_add(1);
            let token = format!("tok_{entropy:016x}FiXtUrE{entropy:016x}");
            let mut values = generated_addresses(entropy);
            values.push(token);
            for value in values {
                let placements = [
                    format!("ubuntu:before{value}after"),
                    format!("docker.io/library/ubuntu:{value}"),
                    format!("docker.io/library/ubuntu:1.2.3-{value}"),
                    format!("docker.io/library/ubuntu{value}:latest"),
                    format!("ghcr.io/{value}/uv:latest"),
                    format!("{value}/library/ubuntu:latest"),
                    format!("user:{value}@docker.io/library/ubuntu"),
                ];
                for reference in placements {
                    if let Some(name) = visible_image_name(&reference) {
                        assert!(!name.contains(&value), "{reference} leaked via {name}");
                    }
                }
            }
        }
    }
}
