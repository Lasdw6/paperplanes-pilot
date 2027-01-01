//! Gets, checks and renews the certificate of a Paperplanes address.
//!
//! One pinned Caddy serves port 443. It uses the ACME account registered here and proves the
//! name on that same port, so no other port opens. It renews by itself, without a restart.

use super::{
    endpoint::{self, Managed, Served},
    executor::{self, Failure, denied, fail, field, staged},
    sha256,
    worker::{Operation, update},
};
use crate::datacenter::{install, invalid};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::unix_ms;
use reqwest::StatusCode;
use ring::{
    rand::{SecureRandom as _, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use rustls::{
    RootCertStore,
    client::WebPkiServerVerifier,
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs, io,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use url::Url;

const UNIT: &str = "paperplanes-datacenter-proxy.service";
const UNIT_FILE: &str = "/etc/systemd/system/paperplanes-datacenter-proxy.service";
const BINARY: &str = "/usr/local/bin/paperplanes-caddy";
/// systemd keeps the state of a service with a temporary user in the first folder, behind a
/// link at the second one.
const STATE: [&str; 2] = [
    "/var/lib/private/paperplanes-caddy",
    "/var/lib/paperplanes-caddy",
];
pub(super) const RESERVED: [&str; 3] = [BINARY, STATE[0], STATE[1]];
const DOWNLOADS: &str = "https://github.com/caddyserver/caddy/releases/download";
/// Room for one attempt, including the checks of the CA from several places.
const ATTEMPT: Duration = Duration::from_secs(90);
const DNS_RETRY_MS: u64 = 15 * 1000;
/// Let's Encrypt allows five failed checks of a name per hour, and stops a name that fails for
/// weeks. So the first hour has four orders, and every hour after that has one.
const ISSUE_RETRY_MS: u64 = 15 * 60 * 1000;
const QUICK_ORDERS: u32 = 4;
const RATE_LIMIT_RETRY_MS: u64 = 60 * 60 * 1000;
/// The CA can name a time that is days away. Asking it again a few times a day does no harm.
pub(super) const LONGEST_WAIT_MS: u64 = 6 * 60 * 60 * 1000;
/// Servers that wait for the same limit should not all come back at the same moment.
const SPREAD_MS: u64 = 5 * 60 * 1000;
const NEARLY_EXPIRED_MS: u64 = 4 * 60 * 1000;
/// How long the proxy may take to answer after a restart.
const START: Duration = Duration::from_secs(30);
const RECHECK_MS: u64 = 5_000;

/// The proxy starts before the sandbox disk and the runtime, so it depends on neither.
const UNIT_BODY: &str = "[Unit]
Description=Paperplanes data center HTTPS proxy
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
DynamicUser=yes
StateDirectory=paperplanes-caddy
StateDirectoryMode=0700
RuntimeDirectory=paperplanes-datacenter-proxy
RuntimeDirectoryMode=0755
LoadCredential=caddy.json:/var/lib/pilot-assess-install/caddy.json
LoadCredential=ca-roots.pem:/var/lib/pilot-assess-install/ca-roots.pem
Environment=HOME=/var/lib/paperplanes-caddy
ExecStart=/usr/local/bin/paperplanes-caddy run --config ${CREDENTIALS_DIRECTORY}/caddy.json
ExecReload=+/usr/local/bin/paperplanes-caddy reload --config /var/lib/pilot-assess-install/caddy.json --address unix//run/paperplanes-datacenter-proxy/admin.sock
Restart=always
RestartSec=5s
TimeoutStopSec=30s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
NoNewPrivileges=yes
LockPersonality=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
";

/// What the proxy really serves, as the Console may show it.
#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Certificate {
    pub(super) not_after_ms: u64,
    trusted: bool,
    renewal_error: Option<String>,
}

fn managed(operation: &Operation) -> Result<&Managed, Failure> {
    operation
        .managed
        .as_ref()
        .ok_or_else(|| denied("local_recovery_required", "missing address record"))
}

fn waits(code: &'static str, detail: &str, for_ms: u64) -> Failure {
    Failure {
        retry_at_ms: Some(unix_ms() + for_ms),
        ..denied(code, detail)
    }
}

/// Register the prepared key with the CA. The same key always gives the same account, so an
/// interrupted registration can run again.
pub(super) async fn register(operation: &Operation) -> Result<(), Failure> {
    let managed = managed(operation)?;
    if managed.account_url.is_some() {
        return Ok(());
    }
    let keys = managed
        .keys
        .as_ref()
        .ok_or_else(|| denied("local_recovery_required", "missing ACME account key"))?;
    let data = &executor::plan(operation)?["data"];
    let url = account(
        field(data, "ca_directory")?,
        &managed.ca_root_pem,
        &keys.account_pem,
    )
    .await
    .map_err(|error| {
        let limited = error.to_string().contains("rateLimited");
        if limited {
            let detail = error.to_string();
            waits(
                "acme_rate_limited",
                &detail,
                limit_pause(&detail, unix_ms()),
            )
        } else {
            waits("https_unreachable", &error.to_string(), 60 * 1000)
        }
    })?;
    update(|saved| {
        if let Some(managed) = &mut saved.managed {
            managed.account_url = Some(url);
        }
    })
    .map_err(fail("local_recovery_required"))
}

async fn account(directory: &str, roots: &str, key_pem: &str) -> io::Result<String> {
    let other = |error: reqwest::Error| io::Error::other(error.without_url());
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .user_agent("paperplanes-pilot");
    for root in reqwest::Certificate::from_pem_bundle(roots.as_bytes()).map_err(other)? {
        client = client.add_root_certificate(root);
    }
    let client = client.build().map_err(other)?;
    let index: Value = client
        .get(directory)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(other)?
        .json()
        .await
        .map_err(other)?;
    let place = |name: &str| same_host(directory, index[name].as_str().unwrap_or_default());
    let (fresh, create) = (place("newNonce")?, place("newAccount")?);
    let der = rcgen::KeyPair::from_pem(key_pem)
        .map_err(|_| invalid())?
        .serialize_der();
    let random = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &random)
        .map_err(|_| invalid())?;
    let mut detail = String::new();
    // The CA may refuse a nonce at any time and then expects another try.
    for _ in 0..5 {
        let answer = client.head(&fresh).send().await.map_err(other)?;
        let nonce = answer
            .headers()
            .get("replay-nonce")
            .and_then(|nonce| nonce.to_str().ok())
            .ok_or_else(invalid)?;
        let body = signed(&key, &random, nonce, &create)?;
        let answer = client
            .post(&create)
            .header("Content-Type", "application/jose+json")
            .body(body)
            .send()
            .await
            .map_err(other)?;
        if matches!(answer.status(), StatusCode::OK | StatusCode::CREATED) {
            let url = answer
                .headers()
                .get("location")
                .and_then(|url| url.to_str().ok())
                .ok_or_else(invalid)?;
            return same_host(directory, url);
        }
        detail = answer.text().await.map_err(other)?;
        detail.truncate(detail.floor_char_boundary(512));
        if !detail.contains("badNonce") {
            break;
        }
    }
    Err(io::Error::other(format!("no ACME account: {detail}")))
}

/// This URL ends up in a CAA record, so it must not end the text of that record early.
fn same_host(directory: &str, found: &str) -> io::Result<String> {
    let (known, url) = (Url::parse(directory), Url::parse(found));
    match (known, url) {
        (Ok(known), Ok(url))
            if url.scheme() == "https"
                && url.origin() == known.origin()
                && url.as_str() == found
                && found.len() <= 512
                && found
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/:._-".contains(&byte)) =>
        {
            Ok(found.to_owned())
        }
        _ => Err(invalid()),
    }
}

fn signed(key: &EcdsaKeyPair, random: &SystemRandom, nonce: &str, url: &str) -> io::Result<String> {
    // An uncompressed point: 4, then x and y.
    let point = key.public_key().as_ref();
    let part = |range: std::ops::Range<usize>| URL_SAFE_NO_PAD.encode(&point[range]);
    let head = json!({
        "alg": "ES256", "nonce": nonce, "url": url,
        "jwk": {"kty": "EC", "crv": "P-256", "x": part(1..33), "y": part(33..65)},
    });
    let head = URL_SAFE_NO_PAD.encode(head.to_string());
    let payload = URL_SAFE_NO_PAD.encode(r#"{"termsOfServiceAgreed":true}"#);
    let signature = key
        .sign(random, format!("{head}.{payload}").as_bytes())
        .map_err(|_| io::Error::other("cannot sign for the CA"))?;
    let signature = URL_SAFE_NO_PAD.encode(signature.as_ref());
    Ok(json!({"protected": head, "payload": payload, "signature": signature}).to_string())
}

/// The two records that let only this server's account get a certificate for the name.
fn caa(account_url: &str) -> [String; 2] {
    [
        format!(
            "0 issue \"letsencrypt.org; accounturi={account_url}; validationmethods=tls-alpn-01\""
        ),
        "0 issuewild \";\"".to_owned(),
    ]
}

/// No order starts on the word of this server's own resolver alone.
pub(super) fn seen_everywhere(operation: &Operation) -> Result<(), Failure> {
    if managed(operation)?.published {
        return Ok(());
    }
    Err(waits(
        "dns_pending",
        "the Console has not seen the records on every name server",
        DNS_RETRY_MS,
    ))
}

/// Wait until this server's own resolver sees exactly the approved records.
pub(super) async fn published(operation: &Operation, data: &Value) -> Result<(), Failure> {
    seen_here(operation, data, |found, approved| found == approved).await
}

/// The same for new addresses of a server that already has its certificate.
pub(super) async fn moved(operation: &Operation, data: &Value) -> Result<(), Failure> {
    seen_here(operation, data, only_approved).await
}

/// A resolver can say for half an hour that the name has no IPv6 address after it got one. That
/// answer hides no address of somebody else, and the Console asks every name server of the zone.
fn only_approved(found: &[IpAddr], approved: &[IpAddr]) -> bool {
    !found.is_empty() && found.iter().all(|address| approved.contains(address))
}

async fn seen_here(
    operation: &Operation,
    data: &Value,
    enough: fn(&[IpAddr], &[IpAddr]) -> bool,
) -> Result<(), Failure> {
    let hostname = field(data, "hostname")?;
    let approved = endpoint::addresses(&data["addresses"])
        .map_err(executor::refused("local_recovery_required"))?;
    let url = managed(operation)?
        .account_url
        .as_deref()
        .ok_or_else(|| denied("local_recovery_required", "missing ACME account"))?;
    let mut found = Vec::new();
    for kind in ["A", "AAAA", "CAA"] {
        let kind_option = format!("--type={kind}");
        // An answer without this kind of record also counts as a failure of the tool.
        let answer = executor::output(
            "/usr/bin/resolvectl",
            &["query", "--legend=no", "--cache=no", &kind_option, hostname],
        )
        .await
        .unwrap_or_default();
        found.push(records(&String::from_utf8_lossy(&answer), kind));
    }
    let mut addresses: Vec<IpAddr> = found[..2]
        .iter()
        .flatten()
        .filter_map(|address| address.parse().ok())
        .collect();
    addresses.sort_unstable();
    if addresses.is_empty() || found[2].is_empty() {
        return Err(waits(
            "dns_pending",
            "the records are not visible yet",
            DNS_RETRY_MS,
        ));
    }
    let mut expected = caa(url);
    expected.sort_unstable();
    found[2].sort_unstable();
    if !enough(&addresses, &approved) || found[2] != expected {
        return Err(waits(
            "dns_conflict",
            &format!("found {addresses:?} and {:?}", found[2]),
            DNS_RETRY_MS,
        ));
    }
    Ok(())
}

/// Lines look like `name IN A 192.0.2.1 -- link: eth0`.
fn records(answer: &str, kind: &str) -> Vec<String> {
    let marker = format!(" IN {kind} ");
    answer
        .lines()
        .filter_map(|line| line.split_once(&marker))
        .map(|(_, data)| {
            let data = data.split_once(" -- link").map_or(data, |(data, _)| data);
            data.trim().to_owned()
        })
        .collect()
}

pub(super) async fn download(plan: &Value) -> Result<(), Failure> {
    let version = field(&plan["caddy"], "version")?;
    let digest = field(&plan["caddy"], "archive_sha256")?;
    let url = format!("{DOWNLOADS}/v{version}/caddy_{version}_linux_amd64.tar.gz");
    executor::download(&url, &staged("artifacts").join("caddy.tar.gz"), digest).await
}

async fn unpack(operation: &Operation) -> Result<(), Failure> {
    let bad = "release_mismatch";
    let archive = staged("artifacts").join("caddy.tar.gz");
    let approved = field(&executor::plan(operation)?["caddy"], "archive_sha256")?;
    let found = install::binary_digest(&archive).map_err(fail(bad))?;
    if found != approved {
        return Err(denied(bad, "caddy.tar.gz"));
    }
    let folder = tempfile::tempdir_in(staged("artifacts")).map_err(fail(bad))?;
    let path = |path: &Path| path.to_str().unwrap_or_default().to_owned();
    executor::run(
        "/usr/bin/tar",
        &[
            "--extract",
            "--gzip",
            "--no-same-owner",
            "--file",
            &path(&archive),
            "--directory",
            &path(folder.path()),
            "caddy",
        ],
        Duration::from_secs(60),
    )
    .await
    .map_err(fail(bad))?;
    let bytes = fs::read(folder.path().join("caddy")).map_err(fail(bad))?;
    let digest = sha256(&bytes);
    // Saved first, so a removal after a power cut knows the file is ours.
    update(|saved| {
        if let Some(managed) = &mut saved.managed {
            managed.caddy_sha256 = Some(digest);
        }
    })
    .map_err(fail("local_recovery_required"))?;
    install::put_file(Path::new(BINARY), &bytes, 0, 0o755).map_err(fail(bad))
}

fn config(operation: &Operation, probe: bool) -> Result<Value, Failure> {
    let plan = executor::plan(operation)?;
    let managed = managed(operation)?;
    let hostname = field(&plan["data"], "hostname")?;
    let key = managed
        .keys
        .as_ref()
        .ok_or_else(|| denied("local_recovery_required", "missing ACME account key"))?;
    // Caddy only opens a family that is in use, or that a change is being checked on.
    let mut addresses = Vec::new();
    let change = managed.change.as_ref().filter(|change| change.open());
    for data in [
        operation.endpoint().map(|current| current.data),
        change.map(|change| change.data.clone()),
    ]
    .into_iter()
    .flatten()
    {
        addresses.extend(
            endpoint::addresses(&data["addresses"])
                .map_err(executor::refused("local_recovery_required"))?,
        );
    }
    let listen = if addresses.iter().all(IpAddr::is_ipv4) {
        "tcp4/:443"
    } else if addresses.iter().all(IpAddr::is_ipv6) {
        "tcp6/:443"
    } else {
        ":443"
    };
    let host = json!([hostname]);
    let mut routes = vec![json!({
        "match": [{"host": host, "path": ["/data/v1/*"]}],
        "terminal": true,
        "handle": [
            {"handler": "request_body", "max_size": 1024 * 1024},
            {
                "handler": "reverse_proxy",
                "upstreams": [{"dial": "127.0.0.1:8082"}],
                "flush_interval": -1,
                "transport": {"protocol": "http", "versions": ["1.1"], "read_timeout": "350s"},
                "headers": {
                    "request": {"delete": [
                        "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "Via"]},
                    "response": {"delete": ["Server", "Via"]},
                },
            },
        ],
    })];
    if probe {
        routes.push(probe_route(operation, hostname)?);
    }
    routes.push(json!({"handle": [{"handler": "static_response", "status_code": 404}]}));
    Ok(json!({
        "admin": {
            "listen": "unix//run/paperplanes-datacenter-proxy/admin.sock",
            "config": {"persist": false},
        },
        "storage": {"module": "file_system", "root": STATE[1]},
        "logging": {"logs": {"default": {
            "writer": {"output": "stderr"}, "encoder": {"format": "json"}, "level": "INFO"}}},
        "apps": {
            "http": {"servers": {"data": {
                "listen": [listen],
                "protocols": ["h1"],
                "automatic_https": {"disable_redirects": true},
                "strict_sni_host": true,
                "read_header_timeout": "10s",
                "idle_timeout": "370s",
                "tls_connection_policies": [{"match": {"sni": host}, "protocol_min": "tls1.2"}],
                "routes": routes,
            }}},
            "tls": {
                "certificates": {"automate": host},
                "automation": {"policies": [{
                    "subjects": host,
                    "key_type": "p256",
                    "issuers": [{
                        "module": "acme",
                        "ca": plan["data"]["ca_directory"],
                        // Without this, Caddy sends every retry to the staging system of Let's
                        // Encrypt first. This account does not exist there.
                        "test_ca": plan["data"]["ca_directory"],
                        // Caddy only looks this account up. It never makes another one.
                        "account_key": key.account_pem,
                        "trusted_roots_pem_files":
                            [format!("/run/credentials/{UNIT}/ca-roots.pem")],
                        "challenges": {"http": {"disabled": true}},
                    }],
                }]},
            },
        },
    }))
}

/// The same probe that a server with its own certificate has, until activation.
fn probe_route(operation: &Operation, hostname: &str) -> Result<Value, Failure> {
    let prep = super::Preparation::from_response(operation.wire(), &operation.prep)
        .map_err(executor::refused("local_recovery_required"))?;
    let token = field(&prep.value, "probe_token")?;
    let plan_sha256 = operation.plan_sha256.as_deref().unwrap_or_default();
    Ok(json!({
        "match": [{
            "host": [hostname],
            "path": [format!("/.well-known/paperplanes-install/{token}")],
        }],
        "terminal": true,
        "handle": [{
            "handler": "static_response",
            "status_code": 200,
            "headers": {"Content-Type": ["text/plain"], "Cache-Control": ["no-store"]},
            "body": executor::probe_digest(token, plan_sha256),
        }],
    }))
}

/// The roots of the approved CA, for this proxy and for checks of it.
pub(super) fn roots() -> std::path::PathBuf {
    staged("ca-roots.pem")
}

/// Stop answering the probe. Connections stay open.
pub(super) async fn retire_probe(operation: &Operation) -> Result<(), Failure> {
    let config = config(operation, false)?.to_string();
    executor::put(&staged("caddy.json"), config.as_bytes()).map_err(fail("activation_pending"))?;
    systemctl(&["reload", UNIT]).await
}

/// Give the running proxy the settings that belong to the saved state. Loading the same ones
/// again changes nothing, so a restart of this worker only repeats it once.
pub(super) async fn load(operation: &Operation, probe: bool) -> Result<(), Failure> {
    static LOADED: Mutex<Option<String>> = Mutex::new(None);
    let config = config(operation, probe)?.to_string();
    let digest = Some(super::sha256(&config));
    if LOADED.lock().is_ok_and(|loaded| *loaded == digest) {
        return Ok(());
    }
    executor::put(&staged("caddy.json"), config.as_bytes()).map_err(fail("https_unreachable"))?;
    systemctl(&["reload", UNIT]).await?;
    if let Ok(mut loaded) = LOADED.lock() {
        *loaded = digest;
    }
    Ok(())
}

/// Put the proxy in place. Every part can run again after a power cut.
async fn install(operation: &Operation) -> Result<(), Failure> {
    let failed = "local_recovery_required";
    unpack(operation).await?;
    let ca = managed(operation)?.ca_root_pem.as_bytes();
    executor::put(&roots(), ca).map_err(fail(failed))?;
    let config = config(operation, true)?.to_string();
    executor::put(&staged("caddy.json"), config.as_bytes()).map_err(fail(failed))?;
    install::put_file(Path::new(UNIT_FILE), UNIT_BODY.as_bytes(), 0, 0o644)
        .map_err(fail(failed))?;
    systemctl(&["daemon-reload"]).await?;
    systemctl(&["enable", UNIT]).await
}

async fn systemctl(args: &[&str]) -> Result<(), Failure> {
    executor::run("/usr/bin/systemctl", args, Duration::from_secs(90))
        .await
        .map_err(fail("https_unreachable"))
}

/// Order the certificate. Nothing runs on this server yet, so the proxy may be restarted.
pub(super) async fn issue(operation: &Operation) -> Result<(), Failure> {
    seen_everywhere(operation)?;
    let data = &executor::plan(operation)?["data"];
    // The address check and the proxy need the same port. No new check starts in this step.
    endpoint::close().await;
    install(operation).await?;
    let since = format!("@{}", unix_ms() / 1000);
    systemctl(&["restart", UNIT]).await?;
    let started = Instant::now();
    let failure = loop {
        if served(data, managed(operation)?)
            .await
            .is_ok_and(|found| found.trusted)
        {
            return Ok(());
        }
        if let Some((code, detail)) = last_problem(&since).await {
            break (code, detail);
        }
        if started.elapsed() > ATTEMPT {
            break ("https_unreachable", "no answer from the CA".to_owned());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    // Caddy has its own retries. Stopped, it cannot use up the limits of the CA.
    systemctl(&["stop", UNIT]).await?;
    let mut failed = 0;
    update(|saved| {
        if let Some(managed) = &mut saved.managed {
            managed.failed_orders = managed.failed_orders.saturating_add(1);
            failed = managed.failed_orders;
        }
    })
    .map_err(fail("local_recovery_required"))?;
    let wait = if failure.0 == "acme_rate_limited" {
        limit_pause(&failure.1, unix_ms())
    } else if failed < QUICK_ORDERS {
        ISSUE_RETRY_MS
    } else {
        RATE_LIMIT_RETRY_MS
    };
    Err(waits(failure.0, &failure.1, wait))
}

/// How long to leave the CA alone. It says when a limit ends, in words like
/// `retry after 2026-08-05 12:00:00 UTC`.
fn limit_pause(detail: &str, now: u64) -> u64 {
    let named = detail
        .split_once("retry after ")
        .and_then(|(_, rest)| rest.split_once(" UTC"))
        .and_then(|(at, _)| utc_ms(at));
    let mut random = [0; 4];
    // Without a random number all servers only come back together.
    let _ = SystemRandom::new().fill(&mut random);
    let spread = u64::from(u32::from_ne_bytes(random)) % SPREAD_MS;
    named
        .map_or(RATE_LIMIT_RETRY_MS, |at| at.saturating_sub(now))
        .saturating_add(spread)
        .clamp(ISSUE_RETRY_MS, LONGEST_WAIT_MS)
}

fn utc_ms(text: &str) -> Option<u64> {
    let (date, clock) = text.split_once(' ')?;
    let three = |text: &str, by| {
        let mut parts = text.split(by).map(|part| part.parse::<u16>().ok());
        let found = (parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(found)
    };
    let ((year, month, day), (hour, minute, second)) = (three(date, '-')?, three(clock, ':')?);
    let small = |number: u16| u8::try_from(number).ok();
    let date = time::Date::from_calendar_date(
        year.into(),
        time::Month::try_from(small(month)?).ok()?,
        small(day)?,
    )
    .ok()?;
    let at = date
        .with_hms(small(hour)?, small(minute)?, small(second)?)
        .ok()?;
    u64::try_from(at.assume_utc().unix_timestamp())
        .ok()?
        .checked_mul(1000)
}

/// The last thing the CA refused, from the proxy's own log.
async fn last_problem(since: &str) -> Option<(&'static str, String)> {
    let log = executor::output(
        "/usr/bin/journalctl",
        &[
            "--unit", UNIT, "--since", since, "--output", "cat", "--lines", "200",
        ],
    )
    .await
    .ok()?;
    String::from_utf8_lossy(&log)
        .lines()
        .rev()
        .find_map(problem)
}

fn problem(line: &str) -> Option<(&'static str, String)> {
    let entry: Value = serde_json::from_str(line).ok()?;
    let logger = entry["logger"].as_str()?;
    if entry["level"] != "error" || !logger.starts_with("tls.") {
        return None;
    }
    let detail = entry["error"].as_str()?;
    let kind = detail
        .split_once("urn:ietf:params:acme:error:")
        .map(|(_, rest)| {
            rest.split(|letter: char| !letter.is_ascii_alphanumeric())
                .next()
                .unwrap_or_default()
        });
    let code = match kind {
        Some("rateLimited") => "acme_rate_limited",
        Some("caa") => "dns_conflict",
        Some("dns") => "dns_pending",
        Some("connection") => "address_unreachable",
        Some("unauthorized" | "tls" | "incorrectResponse") => "address_wrong_host",
        _ => "https_unreachable",
    };
    Some((code, detail.chars().take(512).collect()))
}

pub(super) struct Found {
    pub(super) spki: String,
    pub(super) not_before_ms: u64,
    pub(super) not_after_ms: u64,
    pub(super) trusted: bool,
}

/// Look at port 443 like a visitor and check the certificate against the roots of the CA.
pub(super) async fn served(data: &Value, managed: &Managed) -> io::Result<Found> {
    let hostname = data["hostname"].as_str().ok_or_else(invalid)?;
    let addresses = endpoint::addresses(&data["addresses"]).map_err(|_| invalid())?;
    let mut found = None;
    for address in addresses {
        let next = endpoint::look(hostname, address.is_ipv4()).await?;
        if found
            .as_ref()
            .is_some_and(|first: &Served| first.spki != next.spki)
        {
            return Err(io::Error::other("the addresses serve different keys"));
        }
        found = Some(next);
    }
    let found = found.ok_or_else(invalid)?;
    let trusted = trusts(&managed.ca_root_pem, hostname, &found.chain)?
        && found.not_after_ms > unix_ms() + NEARLY_EXPIRED_MS;
    Ok(Found {
        spki: found.spki,
        not_before_ms: found.not_before_ms,
        not_after_ms: found.not_after_ms,
        trusted,
    })
}

fn trusts(roots: &str, hostname: &str, chain: &[CertificateDer<'_>]) -> io::Result<bool> {
    let mut store = RootCertStore::empty();
    for root in CertificateDer::pem_slice_iter(roots.as_bytes()) {
        store
            .add(root.map_err(|_| invalid())?)
            .map_err(io::Error::other)?;
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), endpoint::crypto())
        .build()
        .map_err(io::Error::other)?;
    let name = ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?;
    let (leaf, others) = chain.split_first().ok_or_else(invalid)?;
    Ok(verifier
        .verify_server_cert(leaf, others, &name, &[], UnixTime::now())
        .is_ok())
}

/// The certificate in use, checked right now. A problem is reported, and nothing restarts.
pub(super) async fn check(operation: &Operation) -> Result<Found, Failure> {
    trusted(&in_use(operation)?, managed(operation)?).await
}

fn in_use(operation: &Operation) -> Result<Value, Failure> {
    operation
        .endpoint()
        .map(|current| current.data)
        .ok_or_else(|| denied("local_recovery_required", "missing plan"))
}

pub(super) async fn trusted(data: &Value, managed: &Managed) -> Result<Found, Failure> {
    let found = served(data, managed)
        .await
        .map_err(fail("https_unreachable"))?;
    if !found.trusted {
        return Err(denied("tls_invalid", "expired or not from the approved CA"));
    }
    Ok(found)
}

/// The same check for a setup step. After a restart it can run before the proxy is up.
pub(super) async fn check_started(operation: &Operation) -> Result<Found, Failure> {
    let started = Instant::now();
    loop {
        match check(operation).await {
            Err(_) if started.elapsed() < START => tokio::time::sleep(Duration::from_secs(1)).await,
            found => return found,
        }
    }
}

/// Check the certificate and save what the Console may show about it.
pub(super) async fn observe(operation: &Operation) -> Result<Found, Failure> {
    let managed = managed(operation)?;
    let found = served(&in_use(operation)?, managed)
        .await
        .map_err(fail("https_unreachable"))?;
    let renewal_error = if renewal_is_late(found.not_before_ms, found.not_after_ms, unix_ms()) {
        last_problem("-24h").await.map(|(code, _)| shown(code))
    } else {
        None
    };
    let certificate = Certificate {
        not_after_ms: found.not_after_ms,
        trusted: found.trusted,
        renewal_error: renewal_error.map(str::to_owned),
    };
    if managed.certificate.as_ref() != Some(&certificate) {
        update(|saved| {
            if let Some(managed) = &mut saved.managed {
                managed.certificate = Some(certificate);
            }
        })
        .map_err(fail("local_recovery_required"))?;
    }
    if !found.trusted {
        return Err(denied("tls_invalid", "expired or not from the approved CA"));
    }
    Ok(found)
}

/// Caddy renews with a third of the lifetime left. A log line before that is old news. The
/// lifetime gets shorter over the years: 90 days, then 64, then 45.
fn renewal_is_late(not_before_ms: u64, not_after_ms: u64, now: u64) -> bool {
    not_after_ms.saturating_sub(now) < not_after_ms.saturating_sub(not_before_ms) / 10 * 3
}

/// The Console knows fewer reasons for a renewal than for the first order.
fn shown(code: &'static str) -> &'static str {
    match code {
        "acme_rate_limited" | "address_unreachable" => code,
        "dns_conflict" | "dns_pending" => "dns_conflict",
        "address_wrong_host" => "address_unreachable",
        _ => "tls_invalid",
    }
}

/// Check the certificate and wait for the Console's outside check. Returns true when both are done.
pub(super) async fn confirmed(operation: &Operation) -> Result<bool, Failure> {
    // The proxy can still be starting, and it repairs a certificate by itself. This step waits
    // for the Console anyway, so it never needs the owner.
    let found = observe(operation)
        .await
        .map_err(|failure| waits(failure.code, &failure.detail, RECHECK_MS))?;
    let Some(confirmed) = &managed(operation)?.proofs.confirmed else {
        return Ok(false);
    };
    if confirmed.spki == found.spki {
        return Ok(true);
    }
    // The outside check was about another key.
    let old = confirmed.proof_sha256.clone();
    update(|saved| {
        if let Some(managed) = &mut saved.managed
            && managed
                .proofs
                .confirmed
                .as_ref()
                .is_some_and(|saved| saved.proof_sha256 == old)
        {
            managed.proofs.confirmed = None;
        }
    })
    .map_err(fail("local_recovery_required"))?;
    Ok(false)
}

/// Remove what `install` created. Returns the files somebody changed, which stay.
pub(super) async fn remove(operation: &Operation) -> io::Result<Vec<String>> {
    let mut kept = Vec::new();
    if Path::new(UNIT_FILE).try_exists()? {
        let stop = ["disable", "--now", UNIT];
        executor::run("/usr/bin/systemctl", &stop, Duration::from_secs(90)).await?;
    }
    install::take_back_file(Path::new(UNIT_FILE), UNIT_BODY.as_bytes())?;
    let ours = operation
        .managed
        .as_ref()
        .and_then(|managed| managed.caddy_sha256.as_deref());
    let binary = Path::new(BINARY);
    install::take_back_file(binary, b"")?;
    if binary.try_exists()? && ours == Some(install::binary_digest(binary)?.as_str()) {
        fs::remove_file(binary)?;
    }
    for path in STATE {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(path)?,
            Ok(_) => fs::remove_file(path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    for path in [UNIT_FILE, BINARY] {
        if Path::new(path).try_exists()? {
            kept.push(path.to_owned());
        }
    }
    executor::run(
        "/usr/bin/systemctl",
        &["daemon-reload"],
        Duration::from_secs(60),
    )
    .await?;
    Ok(kept)
}

/// Reserved names for a server that gets a Paperplanes address.
pub(super) fn paths_are_free() -> bool {
    let free = RESERVED
        .iter()
        .all(|path| matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound));
    if !free {
        tracing::warn!("an earlier Paperplanes proxy is still on this server");
    }
    free
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_records_that_were_asked_for() {
        let answer = "p-1.example.test IN A 9.9.9.9   -- link: eth0\n\
            p-1.example.test IN A 9.9.9.10\n\
            p-1.example.test IN CAA 0 issue \"letsencrypt.org; accounturi=https://ca.example.test/1; validationmethods=tls-alpn-01\" -- link: eth0\n\
            p-1.example.test IN CAA 0 issuewild \";\"\n";
        assert_eq!(records(answer, "A"), ["9.9.9.9", "9.9.9.10"]);
        assert!(records(answer, "AAAA").is_empty());
        assert_eq!(records(answer, "CAA"), caa("https://ca.example.test/1"));
    }

    #[test]
    fn a_missing_address_is_an_old_answer_and_another_one_is_not() {
        let list = |addresses: &[&str]| -> Vec<IpAddr> {
            addresses.iter().map(|one| one.parse().unwrap()).collect()
        };
        let approved = list(&["203.0.113.20", "2001:db8::20"]);
        for (found, enough) in [
            (vec!["203.0.113.20", "2001:db8::20"], true),
            (vec!["203.0.113.20"], true),
            (vec!["2001:db8::20"], true),
            (vec![], false),
            (vec!["203.0.113.10"], false),
            (vec!["203.0.113.10", "2001:db8::20"], false),
            (vec!["203.0.113.10", "203.0.113.20"], false),
        ] {
            assert_eq!(only_approved(&list(&found), &approved), enough, "{found:?}");
        }
    }

    #[test]
    fn caa_records_match_the_shared_vectors() {
        let vectors: Value = serde_json::from_str(wire_v2!("vectors.json")).unwrap();
        let url = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/123456789";
        assert_eq!(vectors["caa"], json!(caa(url)));
    }

    #[test]
    fn an_account_url_cannot_change_the_record_around_it() {
        let directory = "https://ca.example.test/directory";
        assert!(same_host(directory, "https://ca.example.test/acme/acct/1").is_ok());
        for found in [
            "http://ca.example.test/acme/acct/1",
            "https://other.example.test/acme/acct/1",
            "https://ca.example.test/acme/acct/1;x",
            "https://ca.example.test/acme/acct/1\"",
            "https://ca.example.test/acme/acct/1?x=1",
            "https://ca.example.test/a/../b",
            "/acme/acct/1",
            "",
        ] {
            assert!(same_host(directory, found).is_err(), "{found}");
        }
    }

    #[test]
    fn reasons_come_from_what_the_ca_said() {
        let line = |error: &str| {
            json!({"level": "error", "logger": "tls.obtain", "msg": "could not get certificate from issuer",
                "error": error})
            .to_string()
        };
        for (error, code) in [
            (
                "HTTP 429 urn:ietf:params:acme:error:rateLimited - too many",
                "acme_rate_limited",
            ),
            (
                "HTTP 403 urn:ietf:params:acme:error:caa - CAA record",
                "dns_conflict",
            ),
            (
                "HTTP 400 urn:ietf:params:acme:error:connection - refused",
                "address_unreachable",
            ),
            ("dial tcp: i/o timeout", "https_unreachable"),
        ] {
            assert_eq!(problem(&line(error)).unwrap().0, code);
        }
        assert!(problem("Started Paperplanes data center HTTPS proxy.").is_none());
        assert!(problem(r#"{"level":"info","logger":"tls.obtain","error":"x"}"#).is_none());
    }

    #[test]
    fn an_old_problem_is_not_shown_while_the_certificate_is_new() {
        let day = 24 * 60 * 60 * 1000;
        for lifetime in [90, 64, 45] {
            let late =
                |left: u64| renewal_is_late(day, (lifetime + 1) * day, (lifetime + 1 - left) * day);
            assert!(!late(lifetime) && !late(lifetime / 3));
            assert!(late(lifetime / 4) && late(0));
        }
        assert!(renewal_is_late(0, day, 2 * day));
    }

    #[tokio::test]
    #[ignore = "makes one account at the staging system of Let's Encrypt"]
    async fn lets_encrypt_gives_the_same_key_the_same_account() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let roots = include_str!("../../../tests/fixtures/isrg-roots.pem");
        let (staging, key) = (
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            key.serialize_pem(),
        );
        let url = account(staging, roots, &key).await.unwrap();
        assert!(url.starts_with("https://acme-staging-v02.api.letsencrypt.org/acme/acct/"));
        assert_eq!(account(staging, roots, &key).await.unwrap(), url);
    }

    #[test]
    fn the_pause_ends_when_the_ca_says_so() {
        let (minute, now) = (60_000, utc_ms("2026-08-05 12:00:00").unwrap());
        assert_eq!(now, 1_785_931_200_000);
        let pause = |at: &str| {
            let said =
                format!("rateLimited :: too many certificates, retry after {at}: see the docs");
            limit_pause(&said, now)
        };
        let spread = |least: u64| least..least + SPREAD_MS;
        assert!(spread(180 * minute).contains(&pause("2026-08-05 15:00:00 UTC")));
        assert!(spread(60 * minute).contains(&pause("soon")));
        assert_eq!(pause("2026-08-07 12:00:00 UTC"), LONGEST_WAIT_MS);
        assert_eq!(pause("2026-08-05 11:00:00 UTC"), ISSUE_RETRY_MS);
        for bad in [
            "2026-13-05 12:00:00",
            "2026-08-05 25:00:00",
            "2026-08-05",
            "",
            "x y",
        ] {
            assert!(utc_ms(bad).is_none(), "{bad}");
        }
    }
}
