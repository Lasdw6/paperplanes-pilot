//! Proves that a public address reaches this server, before anything is installed.
//!
//! The listener exists only for a direct check of TCP 443. It knows one name, serves one
//! throwaway key, has no application behind it and closes by itself.

use super::{
    certificate::Certificate,
    change::{Change, Endpoint},
    sha256, text,
};
use crate::{assessment, datacenter::invalid};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pilot_proto::{ErrorCode, unix_ms};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use ring::signature::Ed25519KeyPair;
use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring as provider},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{Mutex, Semaphore},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::{FromDer, X509Certificate};

const PORT: u16 = 443;
/// How long the port stays open after the last accepted request.
const OPEN_FOR: Duration = Duration::from_secs(60);
const HANDSHAKE: Duration = Duration::from_secs(10);
const CONNECTIONS: usize = 32;
const PROOF_MS: u64 = 35_000;
const REMEMBERED: usize = 32;
/// How old a proof may be when the Console confirms its outside check.
const CONFIRM_MS: u64 = 5 * 60 * 1000;
const PROOF_PATH: &str = "/authorize/datacenter-endpoint";

/// What a Paperplanes address adds to a saved operation. Installs with the owner's own
/// certificate never have it, so their records keep the bytes they always had.
#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Managed {
    pub(super) keys: Option<Keys>,
    /// Every nonce until it expires. One works once, also after a restart.
    nonces: Vec<(String, u64)>,
    /// The roots that certificates of the approved CA lead to.
    pub(super) ca_root_pem: String,
    pub(super) account_url: Option<String>,
    /// The Console saw the approved records on every name server of the address.
    pub(super) published: bool,
    pub(super) caddy_sha256: Option<String>,
    /// Orders that gave no certificate. After a few of them the pauses get longer.
    pub(super) failed_orders: u32,
    /// A step that waits for something outside this server runs again at this time.
    pub(super) retry_at_ms: Option<u64>,
    pub(super) certificate: Option<Certificate>,
    /// The checks behind the address in use.
    pub(super) proofs: Proofs,
    /// The address in use. Nothing here means the one in the approved plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) current: Option<Endpoint>,
    /// The last requested change of the address, whatever became of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) change: Option<Change>,
}

/// What this server signed about one address, and which of it the Console confirmed.
#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Proofs {
    /// Digests of the proofs signed for the preparation. The approval has to name one of them.
    signed: Vec<String>,
    /// Proofs of the real certificate. The Console confirms one of them.
    issued: Vec<Issued>,
    pub(super) confirmed: Option<Issued>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issued {
    pub(super) proof_sha256: String,
    pub(super) spki: String,
    request_id: String,
    at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Keys {
    proof_pem: String,
    pub(super) account_pem: String,
}

impl Keys {
    pub(super) fn generate() -> Result<(Self, String, String), ErrorCode> {
        let key =
            || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| ErrorCode::Internal);
        let (proof, account) = (key()?, key()?);
        let digest = |key: &KeyPair| sha256(key.subject_public_key_info());
        let digests = (digest(&proof), digest(&account));
        let keys = Self {
            proof_pem: proof.serialize_pem(),
            account_pem: account.serialize_pem(),
        };
        Ok((keys, digests.0, digests.1))
    }
}

impl Managed {
    pub(super) fn new(keys: Keys, ca_root_pem: String) -> Self {
        Self {
            keys: Some(keys),
            ca_root_pem,
            ..Self::default()
        }
    }

    /// Use the nonce of a proof request up. The caller saves that before it does anything else,
    /// so a power cut cannot make the same nonce work again.
    pub(super) fn begin(&mut self, input: &Value, now: u64) -> Result<(), ErrorCode> {
        let expires = super::number(&input["expires_at_ms"])?;
        self.spend(text(&input["nonce"])?, expires, now)
    }

    fn spend(&mut self, nonce: &str, expires: u64, now: u64) -> Result<(), ErrorCode> {
        if expires <= now || expires > now.saturating_add(PROOF_MS) {
            return Err(ErrorCode::ApprovalExpired);
        }
        self.nonces.retain(|(_, end)| *end > now);
        if self.nonces.iter().any(|(used, _)| used == nonce) {
            return Err(ErrorCode::ApprovalReplayed);
        }
        if self.nonces.len() >= REMEMBERED {
            return Err(ErrorCode::RateLimited);
        }
        self.nonces.push((nonce.to_owned(), expires));
        Ok(())
    }
}

impl Proofs {
    /// The address in use only needs the check that was confirmed.
    pub(super) fn settled(&self) -> Self {
        Self {
            confirmed: self.confirmed.clone(),
            ..Self::default()
        }
    }

    /// Remember a signed proof, if a later step has to name it.
    pub(super) fn record(&mut self, stage: Stage, answer: &Value) -> Result<(), ErrorCode> {
        let body = text(&answer["body"])?;
        match stage {
            Stage::Prepared => self.remember(body),
            Stage::Accepted | Stage::Active => {}
            Stage::Issued => {
                let served: Value = serde_json::from_str(body).map_err(|_| ErrorCode::Internal)?;
                let spki = text(&served["served_spki_sha256"])?.to_owned();
                self.issue(body, spki, text(&answer["request_id"])?);
            }
        }
        Ok(())
    }

    pub(super) fn remember(&mut self, body: &str) {
        if self.signed.len() >= REMEMBERED {
            self.signed.remove(0);
        }
        self.signed.push(sha256(body));
    }

    fn issue(&mut self, body: &str, spki: String, request_id: &str) {
        if self.issued.len() >= REMEMBERED {
            self.issued.remove(0);
        }
        self.issued.push(Issued {
            proof_sha256: sha256(body),
            spki,
            request_id: request_id.to_owned(),
            at_ms: unix_ms(),
        });
    }

    /// Whether the plan names a check of the address that this server signed.
    pub(super) fn signed(&self, digest: &Value) -> bool {
        self.signed.iter().any(|signed| digest == signed)
    }

    /// Accept one outside check, once. Returns whether anything changed.
    /// `served` is the key this server serves right now.
    pub(super) fn confirm(
        &mut self,
        claims: &Value,
        served: Option<&str>,
        now: u64,
    ) -> Result<bool, ErrorCode> {
        let proof = self
            .issued
            .iter()
            .find(|proof| {
                claims["https_proof_sha256"] == proof.proof_sha256
                    && claims["proof_request_id"] == proof.request_id
            })
            .ok_or(ErrorCode::ApprovalInvalid)?;
        if let Some(confirmed) = &self.confirmed {
            return if confirmed.proof_sha256 == proof.proof_sha256 {
                Ok(false)
            } else {
                Err(ErrorCode::ApprovalReplayed)
            };
        }
        if now.saturating_sub(proof.at_ms) > CONFIRM_MS {
            return Err(ErrorCode::ApprovalExpired);
        }
        if served != Some(proof.spki.as_str()) {
            return Err(ErrorCode::RuntimeConflict);
        }
        self.confirmed = Some(proof.clone());
        Ok(true)
    }
}

/// The IANA special-purpose ranges, as whole blocks. A few parts of 192.0.0.0/24 and
/// 2001::/23 are reachable, but none of them can be a customer's server.
pub(super) fn public_unicast(address: IpAddr) -> bool {
    let inside = |value: u128, bits: u32, network: u128, prefix: u32| {
        (value ^ network) >> (bits - prefix) == 0
    };
    match address {
        IpAddr::V4(address) => {
            let value = u128::from(address.to_bits());
            ![
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 88, 99, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([224, 0, 0, 0], 3),
            ]
            .into_iter()
            .any(|(network, prefix)| {
                inside(
                    value,
                    32,
                    u128::from(Ipv4Addr::from(network).to_bits()),
                    prefix,
                )
            })
        }
        IpAddr::V6(address) => {
            let value = address.to_bits();
            let network = |a, b| Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0).to_bits();
            // Only 2000::/3 is handed out for public use.
            inside(value, 128, network(0x2000, 0), 3)
                && ![
                    (network(0x2001, 0), 23),
                    (network(0x2001, 0xdb8), 32),
                    (network(0x2002, 0), 16),
                    (network(0x3fff, 0), 20),
                ]
                .into_iter()
                .any(|(network, prefix)| inside(value, 128, network, prefix))
        }
    }
}

/// At most one address per family, IPv4 first, each exactly as it is normally written.
pub(super) fn addresses(value: &Value) -> Result<Vec<IpAddr>, ErrorCode> {
    let found = value
        .as_array()
        .ok_or(ErrorCode::InvalidParams)?
        .iter()
        .map(|address| {
            let raw = text(address)?;
            raw.parse::<IpAddr>()
                .ok()
                .filter(|ip| ip.to_string() == raw && public_unicast(*ip))
                .ok_or(ErrorCode::InvalidParams)
        })
        .collect::<Result<Vec<_>, _>>()?;
    match found.as_slice() {
        [_] | [IpAddr::V4(_), IpAddr::V6(_)] => Ok(found),
        _ => Err(ErrorCode::InvalidParams),
    }
}

/// Addresses this server could be reached at, read from its own interfaces only.
pub(super) async fn candidates() -> Result<Value, ErrorCode> {
    let read = async |args: &[&str]| -> Result<Value, ErrorCode> {
        let (success, bytes) = assessment::tool("/usr/sbin/ip", args)
            .await
            .map_err(|_| ErrorCode::ResultUnavailable)?;
        // Without IPv6 in the kernel the tool prints nothing.
        if bytes.trim_ascii().is_empty() {
            return Ok(json!([]));
        }
        serde_json::from_slice(&bytes)
            .ok()
            .filter(|_| success)
            .ok_or(ErrorCode::ResultUnavailable)
    };
    let links = read(&["-json", "address", "show"]).await?;
    let mut found = json!({});
    for (name, family, flag) in [("ipv4", "inet", "-4"), ("ipv6", "inet6", "-6")] {
        let routes = read(&["-json", flag, "route", "show", "default"]).await?;
        found[name] = candidate(family, &routes, &links);
    }
    Ok(found)
}

fn candidate(family: &str, routes: &Value, links: &Value) -> Value {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let uplinks: Vec<Value> = list(routes)
        .into_iter()
        .map(|route| route["dev"].clone())
        .collect();
    let local: Vec<IpAddr> = list(links)
        .iter()
        .filter(|link| uplinks.contains(&link["ifname"]))
        .flat_map(|link| list(&link["addr_info"]))
        .filter(|entry| {
            entry["family"] == family
                && entry["scope"] == "global"
                && ["temporary", "deprecated", "tentative", "dadfailed"]
                    .iter()
                    .all(|flag| entry[flag] != true)
        })
        .filter_map(|entry| entry["local"].as_str()?.parse().ok())
        .collect();
    let mut public: Vec<IpAddr> = local
        .iter()
        .copied()
        .filter(|ip| public_unicast(*ip))
        .collect();
    public.sort_unstable();
    public.dedup();
    let (address, reason) = match public.as_slice() {
        [one] => (Some(one.to_string()), "found"),
        [] if local.is_empty() => (None, "none"),
        [] => (None, "private"),
        _ => (None, "several"),
    };
    json!({"address": address, "reason": reason})
}

#[derive(Debug)]
struct OneName {
    name: String,
    key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for OneName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        (hello.server_name() == Some(self.name.as_str())).then(|| self.key.clone())
    }
}

struct Open {
    purpose: String,
    until: Arc<StdMutex<Instant>>,
    task: JoinHandle<()>,
}

static OPEN: Mutex<Option<Open>> = Mutex::const_new(None);

/// Close port 443 and wait until it is free again.
pub(super) async fn close() {
    if let Some(open) = OPEN.lock().await.take() {
        open.task.abort();
        let _ = open.task.await;
    }
}

async fn open(name: &str, key_pem: &str, families: &[IpAddr]) -> io::Result<()> {
    let mut current = OPEN.lock().await;
    let purpose = sha256(
        json!([
            name,
            key_pem,
            families.iter().map(IpAddr::is_ipv4).collect::<Vec<_>>()
        ])
        .to_string(),
    );
    let until = Instant::now() + OPEN_FOR;
    if let Some(open) = current.as_ref().filter(|open| open.purpose == purpose) {
        *open.until.lock().map_err(|_| invalid())? = until;
        // The task checks the time under the same lock, so it is either open or finished.
        if !open.task.is_finished() {
            return Ok(());
        }
    }
    if let Some(old) = current.take() {
        old.task.abort();
        let _ = old.task.await;
    }
    let config = Arc::new(server(name, key_pem)?);
    let listeners = families
        .iter()
        .map(|address| listen(address.is_ipv4()))
        .collect::<io::Result<Vec<_>>>()?;
    let until = Arc::new(StdMutex::new(until));
    let task = tokio::spawn(serve(listeners, TlsAcceptor::from(config), until.clone()));
    *current = Some(Open {
        purpose,
        until,
        task,
    });
    Ok(())
}

fn listen(ipv4: bool) -> io::Result<TcpListener> {
    let (socket, any) = if ipv4 {
        (TcpSocket::new_v4()?, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    } else {
        let socket = TcpSocket::new_v6()?;
        // Without this, an IPv6 socket would also take the IPv4 port.
        rustix::net::sockopt::set_ipv6_v6only(&socket, true)?;
        (socket, IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    };
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::new(any, PORT))?;
    socket.listen(64)
}

pub(super) fn crypto() -> Arc<CryptoProvider> {
    Arc::new(provider::default_provider())
}

fn server(name: &str, key_pem: &str) -> io::Result<ServerConfig> {
    let key = KeyPair::from_pem(key_pem).map_err(|_| invalid())?;
    let certificate = CertificateParams::new([name.to_owned()])
        .and_then(|params| params.self_signed(&key))
        .map_err(|_| invalid())?;
    let private = PrivateKeyDer::try_from(key.serialize_der()).map_err(|_| invalid())?;
    let signer = provider::sign::any_supported_type(&private).map_err(|_| invalid())?;
    let resolver = OneName {
        name: name.to_owned(),
        key: Arc::new(CertifiedKey::new(vec![certificate.der().clone()], signer)),
    };
    Ok(ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver)))
}

async fn serve(listeners: Vec<TcpListener>, tls: TlsAcceptor, until: Arc<StdMutex<Instant>>) {
    let slots = Arc::new(Semaphore::new(CONNECTIONS));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let end = match until.lock() {
            Ok(end) if *end > Instant::now() => *end,
            _ => return,
        };
        let accepted = async {
            match listeners.as_slice() {
                [one] => one.accept().await,
                [one, two] => tokio::select! {
                    found = one.accept() => found,
                    found = two.accept() => found,
                },
                _ => Err(invalid()),
            }
        };
        let stream = tokio::select! {
            () = sleep_until(end) => continue,
            Some(_) = connections.join_next() => continue,
            found = accepted => match found {
                Ok((stream, _)) => stream,
                Err(_) => {
                    // For example no free file handle. Do not spin.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let tls = tls.clone();
        connections.spawn(async move {
            let _slot = slot;
            let _ = timeout(HANDSHAKE, async {
                if let Ok(mut stream) = tls.accept(stream).await {
                    let _ = stream.shutdown().await;
                }
            })
            .await;
        });
    }
}

/// Accepts any certificate, because only the key matters here. The handshake signature is
/// still checked, so the peer has to own that key.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, certificate, signed, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, certificate, signed, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// What this server really serves for a name.
pub(super) struct Served {
    pub(super) spki: String,
    pub(super) not_before_ms: u64,
    pub(super) not_after_ms: u64,
    pub(super) chain: Vec<CertificateDer<'static>>,
}

pub(super) async fn look(name: &str, ipv4: bool) -> io::Result<Served> {
    let loopback = if ipv4 {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    look_at(name, SocketAddr::new(loopback, PORT)).await
}

/// A handshake proves that the other side owns the key.
async fn look_at(name: &str, at: SocketAddr) -> io::Result<Served> {
    let config = ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(crypto())))
        .with_no_client_auth();
    let name = ServerName::try_from(name.to_owned()).map_err(io::Error::other)?;
    let stream = timeout(HANDSHAKE, async {
        let stream = TcpStream::connect(at).await?;
        TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
    })
    .await??;
    let (_, session) = stream.get_ref();
    let chain: Vec<_> = session
        .peer_certificates()
        .ok_or_else(invalid)?
        .iter()
        .map(|certificate| certificate.clone().into_owned())
        .collect();
    let first = chain.first().ok_or_else(invalid)?;
    let (_, leaf) = X509Certificate::from_der(first).map_err(|_| invalid())?;
    let ms = |at: x509_parser::time::ASN1Time| {
        u64::try_from(at.timestamp()).map_or_else(|_| Err(invalid()), |seconds| Ok(seconds * 1000))
    };
    Ok(Served {
        spki: sha256(leaf.public_key().raw),
        not_before_ms: ms(leaf.validity().not_before)?,
        not_after_ms: ms(leaf.validity().not_after)?,
        chain,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Stage {
    Prepared,
    Accepted,
    Issued,
    Active,
}

/// Everything a proof says that does not come from the request itself.
pub(super) struct Subject<'a> {
    pub(super) stage: Stage,
    pub(super) revision: u64,
    pub(super) account_id: &'a Value,
    pub(super) host_id: &'a Value,
    pub(super) pilot_id: &'a Value,
    pub(super) digest: String,
    /// The name and addresses.
    pub(super) data: &'a Value,
    pub(super) session_nonce: &'a Value,
    /// The key of the temporary listener. Without it, the proxy already has the port.
    pub(super) proof_spki: Option<&'a Value>,
    pub(super) authority_der: &'a str,
}

/// Look at what port 443 serves, and sign that for one fresh nonce. The port is opened for
/// this until the proxy with the real certificate has it. The caller remembers the proof.
pub(super) async fn prove(
    managed: &Managed,
    input: &Value,
    request_id: &str,
    subject: &Subject<'_>,
) -> Result<Value, ErrorCode> {
    let nonce = text(&input["nonce"])?;
    let expires = super::number(&input["expires_at_ms"])?;
    if input["revision"] != subject.revision {
        return Err(ErrorCode::NotFound);
    }
    let certificate = managed.certificate.as_ref().map(|found| found.not_after_ms);
    let hostname = text(&subject.data["hostname"])?;
    let addresses = addresses(&subject.data["addresses"])?;
    let conflict = |error: io::Error| {
        tracing::warn!(%error, "port 443 cannot be used for the address check");
        ErrorCode::RuntimeConflict
    };
    if subject.proof_spki.is_some() {
        let key = &managed.keys.as_ref().ok_or(ErrorCode::Forbidden)?.proof_pem;
        open(hostname, key, &addresses).await.map_err(conflict)?;
    }
    let mut spki = None;
    for address in &addresses {
        let served = look(hostname, address.is_ipv4()).await.map_err(conflict)?;
        let expected = match subject.proof_spki {
            Some(key) => *key == served.spki,
            None => {
                Some(served.not_after_ms) == certificate
                    && spki.as_ref().is_none_or(|first| *first == served.spki)
            }
        };
        if !expected {
            return Err(conflict(io::Error::other("another program answered")));
        }
        spki = Some(served.spki);
    }
    let spki = spki.ok_or(ErrorCode::Internal)?;
    let body = json!({
        "account_id": subject.account_id,
        "host_id": subject.host_id,
        "pilot_id": subject.pilot_id,
        "operation_id": input["operation_id"],
        "revision": input["revision"],
        "plan_sha256": subject.digest,
        "session_nonce": subject.session_nonce,
        "nonce": nonce,
        "expires_at_ms": expires,
        "hostname": hostname,
        "addresses": subject.data["addresses"],
        "served_spki_sha256": spki,
        "cert_not_after_ms": certificate,
        "acme_account_url": managed.account_url,
        "phase": subject.stage,
    });
    super::schema_in(super::Wire::V2, "endpoint-proof-body", &body)?;
    let body = body.to_string();
    let answer = signed(subject.authority_der, &body, request_id, unix_ms() / 1000)?;
    Ok(answer)
}

fn signed(
    authority_der: &str,
    body: &str,
    request_id: &str,
    issued_at: u64,
) -> Result<Value, ErrorCode> {
    let der = super::decode(authority_der, 4096)?;
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| ErrorCode::Internal)?;
    let message = pilot::authority_message(PROOF_PATH, body, request_id, issued_at);
    Ok(json!({
        "request_id": request_id,
        "issued_at": issued_at,
        "body": body,
        "signature": URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes())),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(wire_v2!("vectors.json")).unwrap()
    }

    #[test]
    fn only_public_addresses_in_their_normal_form_are_accepted() {
        let vectors = vectors();
        for refused in vectors["refused_addresses"].as_array().unwrap() {
            assert_eq!(
                addresses(refused),
                Err(ErrorCode::InvalidParams),
                "{refused}"
            );
        }
        for accepted in vectors["accepted_addresses"].as_array().unwrap() {
            assert!(addresses(accepted).is_ok(), "{accepted}");
        }
    }

    #[test]
    fn a_candidate_is_offered_only_when_there_is_no_doubt() {
        let routes = json!([{"dst": "default", "gateway": "9.9.9.1", "dev": "eth0"}]);
        let links = |entries: Value| {
            json!([{"ifname": "eth0", "addr_info": entries},
                {"ifname": "eth1", "addr_info": [
                    {"family": "inet", "scope": "global", "local": "149.112.112.112"}]}])
        };
        let v4 = |local: &str| json!({"family": "inet", "scope": "global", "local": local});
        for (entries, address, reason) in [
            (json!([v4("9.9.9.9")]), json!("9.9.9.9"), "found"),
            (
                json!([v4("9.9.9.9"), v4("10.0.0.5")]),
                json!("9.9.9.9"),
                "found",
            ),
            (
                json!([v4("9.9.9.9"), v4("9.9.9.10")]),
                json!(null),
                "several",
            ),
            (json!([v4("10.0.0.5")]), json!(null), "private"),
            (json!([]), json!(null), "none"),
        ] {
            assert_eq!(
                candidate("inet", &routes, &links(entries)),
                json!({"address": address, "reason": reason})
            );
        }
        let v6 = |local: &str, flag: &str| json!({"family": "inet6", "scope": "global", "local": local, flag: true});
        let entries = json!([
            v6("2620:fe::1", "temporary"),
            v6("2620:fe::2", "deprecated"),
            v6("2620:fe::3", "tentative"),
            v6("2620:fe::fe", "mngtmpaddr"),
        ]);
        assert_eq!(
            candidate("inet6", &routes, &links(entries)),
            json!({"address": "2620:fe::fe", "reason": "found"})
        );
        // No default route in this family.
        let found = candidate("inet", &json!([]), &links(json!([v4("9.9.9.9")])));
        assert_eq!(found["reason"], "none");
    }

    #[test]
    fn a_nonce_works_once_and_only_while_it_is_fresh() {
        let mut managed = Managed::default();
        assert_eq!(
            managed.spend("a", 100, 100),
            Err(ErrorCode::ApprovalExpired)
        );
        assert_eq!(
            managed.spend("a", 101 + PROOF_MS, 100),
            Err(ErrorCode::ApprovalExpired)
        );
        managed.spend("a", 200, 100).unwrap();
        let mut restarted: Managed = serde_json::from_value(json!(managed)).unwrap();
        assert_eq!(
            restarted.spend("a", 200, 150),
            Err(ErrorCode::ApprovalReplayed)
        );
        for number in 0..REMEMBERED - 1 {
            restarted.spend(&number.to_string(), 200, 150).unwrap();
        }
        assert_eq!(restarted.spend("z", 200, 150), Err(ErrorCode::RateLimited));
        restarted.spend("z", 300, 200).unwrap();
    }

    #[tokio::test]
    async fn the_port_serves_one_name_and_closes_by_itself() {
        let (keys, proof_spki, _) = Keys::generate().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let at = listener.local_addr().unwrap();
        let tls = TlsAcceptor::from(Arc::new(
            server("p-1.example.test", &keys.proof_pem).unwrap(),
        ));
        let until = Arc::new(StdMutex::new(Instant::now() + OPEN_FOR));
        let task = tokio::spawn(serve(vec![listener], tls, until.clone()));
        let served = look_at("p-1.example.test", at).await.unwrap();
        assert_eq!(served.spki, proof_spki);
        assert!(look_at("p-2.example.test", at).await.is_err());
        // A silent visitor does not keep it open.
        let _silent = TcpStream::connect(at).await.unwrap();
        *until.lock().unwrap() = Instant::now();
        let _last = TcpStream::connect(at).await;
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert!(TcpStream::connect(at).await.is_err());
    }

    #[test]
    fn one_outside_check_is_accepted_once() {
        let mut managed = Managed::default();
        for number in 1..=2 {
            managed.proofs.issued.push(Issued {
                proof_sha256: format!("proof {number}"),
                spki: "key".into(),
                request_id: format!("request {number}"),
                at_ms: 1000,
            });
        }
        let claims = |proof: u32, request: u32| {
            json!({"https_proof_sha256": format!("proof {proof}"),
                "proof_request_id": format!("request {request}")})
        };
        let late = 1001 + CONFIRM_MS;
        for (claims, served, now, code) in [
            (claims(3, 1), Some("key"), 1000, ErrorCode::ApprovalInvalid),
            (claims(1, 2), Some("key"), 1000, ErrorCode::ApprovalInvalid),
            (claims(1, 1), Some("key"), late, ErrorCode::ApprovalExpired),
            (claims(1, 1), Some("new"), 1000, ErrorCode::RuntimeConflict),
            (claims(1, 1), None, 1000, ErrorCode::RuntimeConflict),
        ] {
            assert_eq!(managed.proofs.confirm(&claims, served, now), Err(code));
            assert!(managed.proofs.confirmed.is_none());
        }
        assert_eq!(
            managed.proofs.confirm(&claims(2, 2), Some("key"), 1000),
            Ok(true)
        );
        let mut restarted: Managed = serde_json::from_value(json!(managed)).unwrap();
        // The same answer may arrive late and again, and another proof never replaces it.
        assert_eq!(
            restarted.proofs.confirm(&claims(2, 2), None, late),
            Ok(false)
        );
        assert_eq!(
            restarted.proofs.confirm(&claims(1, 1), Some("key"), 1000),
            Err(ErrorCode::ApprovalReplayed)
        );
        assert_eq!(restarted.proofs.confirmed.unwrap().proof_sha256, "proof 2");
    }

    #[test]
    fn signs_the_shared_proof_exactly() {
        let seed = hex::decode(vectors()["authority_test_seed"].as_str().unwrap()).unwrap();
        let mut der = hex::decode("302e020100300506032b657004220420").unwrap();
        der.extend(seed);
        let der = URL_SAFE_NO_PAD.encode(der);
        for result in [
            wire_v2!("fixtures/endpoint-proof-prepared-result.json"),
            wire_v2!("fixtures/endpoint-proof-active-result.json"),
        ] {
            let expected: Value = serde_json::from_str(result).unwrap();
            let made = signed(
                &der,
                expected["body"].as_str().unwrap(),
                expected["request_id"].as_str().unwrap(),
                expected["issued_at"].as_u64().unwrap(),
            );
            assert_eq!(made.unwrap(), expected);
        }
    }
}
