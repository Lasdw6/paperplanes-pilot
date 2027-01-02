use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use pilot_audit::IngressCounts;
use pilot_proto::{
    ErrorCode, FromConsole, FromPilot, Identity, MAX_MESSAGE_BYTES, Op, Outcome, Response,
    SUBPROTOCOL, VERSION, unix_ms, valid_identifier,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{HashSet, VecDeque},
    fs::File,
    io::{self, BufReader},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    connect_async_tls_with_config,
    tungstenite::{
        Message, client::IntoClientRequest, http::header::SEC_WEBSOCKET_PROTOCOL,
        protocol::WebSocketConfig,
    },
};
use url::Url;
use uuid::Uuid;
use x509_parser::{extensions::GeneralName, prelude::*};

mod hosted;
mod renewal;
pub use hosted::{
    BACKUP_CAPABILITY, CANNOT_SLEEP_CAPABILITY, CAPACITY_CAPABILITY, ELASTIC_CAPABILITY,
    HEALTH_CAPABILITY, HealthReport, HostAuthorityChallenge, HostedHello, HostedOp, HostedOutcome,
    HostedRequest, IMAGE_CHECK_CAPABILITY, OPERATIONS_CAPABILITY, PLACEMENT_CAPABILITY,
    PLACEMENT_CONFIRMATION_CAPABILITY, POWER_CAPABILITY, POWER_ENABLED_CAPABILITY,
    SIGNED_RELEASES_CAPABILITY, SIGNER_FENCE_CAPABILITY, SIGNER_REPORT_CAPABILITY,
    SLEEP_STORAGE_CAPABILITY, TYPE_SLEEP_CAPABILITY, TYPES_CAPABILITY,
};
pub use renewal::Renewal;
use renewal::{Credentials, RENEWAL_RETRY, RenewalSession};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Pending<'a> = Option<BoxFuture<'a, Result<Response, HandlerError>>>;

/// Requests that were sent to the runtime. Only polling them records how they ended, and
/// one of them can hold a lock that another one needs.
#[derive(Default)]
struct HostedPending<'a> {
    open: FuturesUnordered<BoxFuture<'a, (Uuid, usize, Value)>>,
    lanes: [usize; hosted::LANES],
    /// Those whose answer the Console did not get, also after they ended.
    unanswered: Vec<Order>,
}

struct Order {
    id: Uuid,
    op: HostedOp,
    key: Option<String>,
    running: bool,
}

impl<'a> HostedPending<'a> {
    fn push(&mut self, op: HostedOp, key: Option<String>, request: BoxFuture<'a, Value>) {
        let (id, lane) = (Uuid::new_v4(), op.lane());
        self.lanes[lane] += 1;
        self.unanswered.push(Order {
            id,
            op,
            key,
            running: true,
        });
        self.open
            .push(Box::pin(async move { (id, lane, request.await) }));
    }

    fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    async fn next(&mut self) -> Option<(usize, Value)> {
        let (id, lane, response) = self.open.next().await?;
        self.lanes[lane] -= 1;
        if let Some(order) = self.unanswered.iter_mut().find(|order| order.id == id) {
            order.running = false;
        }
        Some((lane, response))
    }

    /// The answers of all that ended are sent.
    fn answered(&mut self) {
        self.unanswered.retain(|order| order.running);
    }

    /// Whether this very order still runs.
    fn runs(&self, op: HostedOp, key: Option<&str>) -> bool {
        key.is_some()
            && self
                .unanswered
                .iter()
                .any(|order| order.running && order.op == op && order.key.as_deref() == key)
    }

    /// Whether one of these may be this order.
    fn may_know(&self, op: HostedOp, key: &str) -> bool {
        self.unanswered
            .iter()
            .any(|order| order.op == op && order.key.as_deref().is_none_or(|known| known == key))
    }

    fn append(&mut self, other: Self) {
        for (lanes, more) in self.lanes.iter_mut().zip(other.lanes) {
            *lanes += more;
        }
        self.open.extend(other.open);
        self.unanswered.extend(other.unanswered);
        while self.unanswered.len() > 2 * EARLIER_REQUESTS
            && let Some(ended) = self.unanswered.iter().position(|order| !order.running)
        {
            self.unanswered.remove(ended);
        }
    }

    /// Never ends.
    async fn keep_running(&mut self) {
        while self.next().await.is_some() {}
        std::future::pending().await
    }
}

/// With this many requests of earlier connections, Pilot finishes one before it connects
/// again. Every one holds a connection to the runtime.
const EARLIER_REQUESTS: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const FLEET_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const FLEET_PROGRESS_GRACE: Duration = Duration::from_secs(15);

#[derive(Default)]
struct FleetHeartbeat {
    active_until: Option<(Uuid, Instant)>,
    requested_operations: HashSet<Uuid>,
}

impl FleetHeartbeat {
    fn request(&mut self, operation: Uuid, now: Instant) -> bool {
        if !self.requested_operations.insert(operation) {
            return false;
        }
        let was_idle = self.interval(now) == HEARTBEAT_INTERVAL;
        self.active_until = Some((operation, now + FLEET_PROGRESS_GRACE));
        was_idle
    }

    fn observe(&mut self, progress: Option<(Uuid, bool)>, now: Instant) {
        let Some((operation, active)) = progress else {
            return;
        };
        if active {
            if self
                .active_until
                .is_none_or(|(tracked, until)| tracked == operation || until <= now)
            {
                self.active_until = Some((operation, now + FLEET_PROGRESS_GRACE));
            }
        } else if self
            .active_until
            .is_some_and(|(tracked, _)| tracked == operation)
        {
            self.active_until = None;
        }
    }

    fn interval(&self, now: Instant) -> Duration {
        if self.active_until.is_some_and(|(_, until)| now < until) {
            FLEET_HEARTBEAT_INTERVAL
        } else {
            HEARTBEAT_INTERVAL
        }
    }
}
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const INGRESS_WINDOW: Duration = Duration::from_secs(1);
const MAX_MESSAGES_PER_SECOND: usize = 32;
const MAX_EXCESS_MESSAGES_PER_WINDOW: u32 = 64;
const MAX_OVERLOADED_WINDOWS: u8 = 3;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("could not load console CA certificates")]
    Ca,
    #[error("could not load Pilot client certificates")]
    Certificate,
    #[error("could not load Pilot client private key")]
    Key,
    #[error("Pilot certificate must carry the configured account and Pilot URI SAN")]
    Identity,
    #[error("invalid TLS configuration or unmatched certificate and key")]
    Configuration,
    #[error("could not load the Pilot client CA")]
    ClientCa,
    #[error(
        "Pilot certificate is invalid for client authentication or outside its validity period"
    )]
    ClientChain,
    #[error("could not generate the Pilot renewal key and CSR")]
    Csr,
    #[error("could not save renewed Pilot credentials")]
    Storage,
}

fn certificates(path: &Path) -> std::io::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut BufReader::new(File::open(path)?)).collect()
}

fn verified_identity<'a>(
    leaf: &'a CertificateDer<'_>,
    identity: &Identity,
    exact_san: bool,
) -> Result<X509Certificate<'a>, TlsError> {
    let (remaining, certificate) =
        X509Certificate::from_der(leaf.as_ref()).map_err(|_| TlsError::Certificate)?;
    if !remaining.is_empty() || !identity.valid() {
        return Err(TlsError::Certificate);
    }
    let san = certificate
        .subject_alternative_name()
        .map_err(|_| TlsError::Certificate)?
        .ok_or(TlsError::Identity)?;
    let mut uris = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    if uris.next() != Some(identity.san_uri().as_str())
        || uris.next().is_some()
        || (exact_san && san.value.general_names.len() != 1)
    {
        return Err(TlsError::Identity);
    }
    Ok(certificate)
}

pub fn enrollment_spki(mut pem: &[u8], identity: &Identity) -> Result<Vec<u8>, TlsError> {
    let certificates = rustls_pemfile::certs(&mut pem)
        .collect::<io::Result<Vec<_>>>()
        .map_err(|_| TlsError::Certificate)?;
    let leaf = certificates.first().ok_or(TlsError::Certificate)?;
    let certificate = verified_identity(leaf, identity, true)?;
    Ok(certificate.public_key().raw.to_vec())
}

pub fn enrollment_identity(mut pem: &[u8]) -> Result<Identity, TlsError> {
    let certs = rustls_pemfile::certs(&mut pem)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| TlsError::Certificate)?;
    let leaf = certs.first().ok_or(TlsError::Certificate)?;
    let (_, cert) = X509Certificate::from_der(leaf.as_ref()).map_err(|_| TlsError::Certificate)?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| TlsError::Identity)?
        .ok_or(TlsError::Identity)?;
    let [GeneralName::URI(uri)] = san.value.general_names.as_slice() else {
        return Err(TlsError::Identity);
    };
    let (account_id, pilot_id) = uri
        .strip_prefix("spiffe://paperplanes/account/")
        .and_then(|suffix| suffix.split_once("/pilot/"))
        .ok_or(TlsError::Identity)?;
    let identity = Identity {
        account_id: account_id.into(),
        pilot_id: pilot_id.into(),
    };
    verified_identity(leaf, &identity, true)?;
    Ok(identity)
}

pub fn certificate_expiry(bootstrap: &Path, bundle: Option<&Path>) -> Result<String, TlsError> {
    let certs = if let Some(bundle) = bundle {
        match File::open(bundle) {
            Ok(file) => renewal::read_bundle(file)?.0,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                certificates(bootstrap).map_err(|_| TlsError::Certificate)?
            }
            Err(_) => return Err(TlsError::Storage),
        }
    } else {
        certificates(bootstrap).map_err(|_| TlsError::Certificate)?
    };
    let leaf = certs.first().ok_or(TlsError::Certificate)?;
    let (_, certificate) =
        X509Certificate::from_der(leaf.as_ref()).map_err(|_| TlsError::Certificate)?;
    certificate
        .validity()
        .not_after
        .to_rfc2822()
        .map_err(|_| TlsError::Certificate)
}

fn private_key(path: &Path) -> std::io::Result<Option<PrivateKeyDer<'static>>> {
    rustls_pemfile::private_key(&mut BufReader::new(File::open(path)?))
}

pub fn load_tls(
    ca_path: Option<&Path>,
    cert_path: &Path,
    key_path: &Path,
    identity: &Identity,
) -> Result<Arc<ClientConfig>, TlsError> {
    let roots = server_roots(ca_path)?;
    let (certs, key) = read_client_pair(cert_path, key_path)?;
    verified_identity(certs.first().ok_or(TlsError::Certificate)?, identity, false)?;
    make_tls(roots, certs, key)
}

fn server_roots(ca_path: Option<&Path>) -> Result<RootCertStore, TlsError> {
    if let Some(path) = ca_path {
        return ca_roots(path).map_err(|_| TlsError::Ca);
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        return Err(TlsError::Ca);
    }
    Ok(roots)
}

fn ca_roots(path: &Path) -> Result<RootCertStore, ()> {
    let mut roots = RootCertStore::empty();
    for root in certificates(path).map_err(|_| ())? {
        roots.add(root).map_err(|_| ())?;
    }
    if roots.is_empty() {
        return Err(());
    }
    Ok(roots)
}

type ClientPair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn read_client_pair(cert_path: &Path, key_path: &Path) -> Result<ClientPair, TlsError> {
    let certs = certificates(cert_path).map_err(|_| TlsError::Certificate)?;
    let key = private_key(key_path)
        .map_err(|_| TlsError::Key)?
        .ok_or(TlsError::Key)?;
    Ok((certs, key))
}

fn server_tls(
    roots: RootCertStore,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, TlsError> {
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::Configuration)?
            .with_root_certificates(roots),
    )
}

fn make_tls(
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let config = server_tls(roots)?
        .with_client_auth_cert(certs, key)
        .map_err(|_| TlsError::Configuration)?;
    Ok(Arc::new(config))
}

pub struct Received {
    pub request: Box<RawValue>,
    pub unix_ms: u64,
    pub instant: StdInstant,
}

#[derive(Clone)]
pub struct Cancellation {
    disconnected: watch::Receiver<()>,
    shutdown: watch::Receiver<bool>,
}

impl Cancellation {
    pub fn is_cancelled(&self) -> bool {
        self.disconnected.has_changed().is_err()
            || *self.shutdown.borrow()
            || self.shutdown.has_changed().is_err()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("audit output is unavailable")]
pub struct HandlerError;

#[async_trait]
pub trait Handler: Sync {
    async fn handle(
        &self,
        received: Received,
        cancellation: &Cancellation,
    ) -> Result<Response, HandlerError>;
    fn busy(&self, received: Received) -> Response;

    // The v0 peer acknowledged a message sent after the approved assessment.
    fn restrict_gateway_addresses(&self) -> bool {
        false
    }

    fn approved_report_delivered(&self) -> Result<(), HandlerError> {
        Ok(())
    }
    fn ingress(&self, counts: IngressCounts, closed: bool) -> Result<(), HandlerError>;

    async fn prepare_hosted_session(&self) {}

    async fn refresh_hosted_features(&self) {
        self.prepare_hosted_session().await;
    }

    fn hosted_hello(&self) -> Option<HostedHello<'_>> {
        None
    }

    fn begin_hosted_session(&self, _epoch: u64) -> bool {
        false
    }

    fn hosted_revocations_verified(
        &self,
        _epoch: u64,
        _nonce: &str,
        _through: u64,
        _proof: &str,
    ) -> bool {
        false
    }

    fn hosted_authority_proof(
        &self,
        _request: &HostAuthorityChallenge,
        _epoch: u64,
        _nonce: &str,
    ) -> Option<Value> {
        None
    }

    fn hosted_request_id_valid(&self, _id: &str) -> bool {
        true
    }

    fn host_operation(&self, _text: &str, _epoch: u64) -> Result<&'static str, &'static str> {
        Err("host_operations_unavailable")
    }

    fn datacenter_host(&self) -> bool {
        false
    }

    /// Answer a data center activation or removal frame. No answer means it was refused.
    async fn datacenter_frame(
        &self,
        _text: &str,
        _epoch: u64,
        _nonce: &str,
        _reconciled: bool,
    ) -> Option<Value> {
        None
    }

    fn fleet_operations(&self) -> bool {
        false
    }

    fn fleet_operation(&self, _message: &str) -> bool {
        false
    }

    fn fleet_progress(&self, _durable_results: bool) -> Vec<Value> {
        Vec::new()
    }

    fn fleet_operation_state(&self) -> Option<(Uuid, bool)> {
        None
    }

    fn fleet_reconcile_results(&self) -> bool {
        false
    }

    fn hosted_signer_ack(&self, _digest: &str, _kid: &str) {}

    fn hosted_placement_ready(&self) -> bool {
        true
    }

    fn hosted_signer_set(&self) -> Option<String> {
        None
    }

    /// Whether the runtime waits for a confirmation after a reboot, with the
    /// `boot_id` that the answer is about. `None` while that is unknown.
    fn hosted_placement_confirmation(&self) -> Option<Value> {
        None
    }

    /// The sandbox image, while the server takes no new sandboxes because of it:
    /// `checking` after a start, or `failed` or `timed_out`.
    fn hosted_image_check(&self) -> Option<&'static str> {
        None
    }

    /// Ends as soon as the image is no longer being checked.
    async fn hosted_image_check_ended(&self) {
        std::future::pending().await
    }

    async fn hosted_report(
        &self,
        _epoch: u64,
        _sequence: u64,
        _health: Option<HealthReport>,
        _capacity: bool,
        _power: bool,
    ) -> Result<Value, HandlerError> {
        Err(HandlerError)
    }

    async fn handle_hosted(
        &self,
        request: HostedRequest,
        _received_ms: u64,
        _received_at: StdInstant,
        _cancellation: &Cancellation,
    ) -> Value {
        request.response(Err((ErrorCode::UnsupportedOp, false)))
    }
}

#[derive(Clone, Copy, Default)]
pub struct LinkStatus {
    pub connected: bool,
    pub renewal_supported: bool,
    pub hosted_reconciled: bool,
}

type RenewalReply = oneshot::Sender<Result<(), &'static str>>;

pub struct LinkControl {
    status: watch::Sender<LinkStatus>,
    requests: mpsc::Receiver<RenewalReply>,
}

#[derive(Clone)]
pub struct LocalLink {
    status: watch::Receiver<LinkStatus>,
    requests: mpsc::Sender<RenewalReply>,
}

impl LinkControl {
    pub fn channel() -> (Self, LocalLink) {
        let (status, state) = watch::channel(LinkStatus::default());
        let (send, requests) = mpsc::channel(1);
        (
            Self { status, requests },
            LocalLink {
                status: state,
                requests: send,
            },
        )
    }
}

impl LocalLink {
    pub fn status(&self) -> LinkStatus {
        *self.status.borrow()
    }

    pub async fn renew(&self) -> Result<(), &'static str> {
        let status = self.status();
        if !status.connected {
            return Err("Pilot is disconnected from the console");
        }
        if !status.renewal_supported {
            return Err("certificate renewal is unavailable in this console session");
        }
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(reply)
            .map_err(|_| "Pilot is busy or unavailable")?;
        timeout(Duration::from_secs(55), result)
            .await
            .map_err(|_| "certificate renewal timed out")?
            .map_err(|_| "console disconnected during certificate renewal")?
    }
}

pub struct Link {
    pub url: Url,
    pub tls: Arc<ClientConfig>,
    pub renewal: Option<Renewal>,
    pub identity: Identity,
    pub capabilities: Vec<Op>,
    pub allowed_profiles: Vec<String>,
    pub pilot_version: &'static str,
}

#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    #[error("console connection failed")]
    Connect,
    #[error("console protocol negotiation failed")]
    Negotiation,
    #[error("hosted capabilities changed")]
    HostedCapabilitiesChanged,
    #[error("console transport closed")]
    Closed,
    #[error("console message invalid")]
    Message,
    #[error(
        "legacy host upgrades are disabled; negotiate hosted.operations.v2 and submit owner approval"
    )]
    LegacyHostOperation,
    #[error("Pilot certificate expired")]
    CertificateExpired,
    #[error(transparent)]
    CredentialPromotion(#[from] TlsError),
    #[error("console heartbeat timed out")]
    Heartbeat,
    #[error("console repeatedly exceeded the ingress budget")]
    IngressLimit,
    #[error(transparent)]
    Handler(#[from] HandlerError),
}

#[derive(Default)]
struct Ingress {
    messages: VecDeque<Instant>,
    counts: IngressCounts,
    overloaded_windows: u8,
}

impl Ingress {
    fn admit(&mut self, now: Instant) -> Result<bool, ConnectionError> {
        while self
            .messages
            .front()
            .is_some_and(|at| now - *at >= INGRESS_WINDOW)
        {
            self.messages.pop_front();
        }
        if self.messages.len() < MAX_MESSAGES_PER_SECOND {
            self.messages.push_back(now);
            return Ok(true);
        }
        self.counts.message_rate += 1;
        if self.counts.message_rate >= MAX_EXCESS_MESSAGES_PER_WINDOW {
            return Err(ConnectionError::IngressLimit);
        }
        Ok(false)
    }

    fn record_response(&mut self, response: &Response) {
        if matches!(
            response.outcome,
            Outcome::Error {
                code: ErrorCode::RateLimited
            }
        ) {
            self.counts.policy_rate += 1;
        }
    }

    fn finish_window(&mut self, handler: &impl Handler) -> Result<(), ConnectionError> {
        if self.counts.busy > 0 || self.counts.message_rate > 0 {
            self.overloaded_windows += 1;
            if self.overloaded_windows >= MAX_OVERLOADED_WINDOWS {
                return Err(ConnectionError::IngressLimit);
            }
        } else {
            self.overloaded_windows = 0;
        }
        self.flush(handler, false)?;
        Ok(())
    }

    fn flush(&mut self, handler: &impl Handler, closed: bool) -> Result<(), HandlerError> {
        let counts = std::mem::take(&mut self.counts);
        if closed || counts.busy > 0 || counts.message_rate > 0 || counts.policy_rate > 0 {
            handler.ingress(counts, closed)?;
        }
        Ok(())
    }
}

fn jittered_backoff(cap: Duration) -> Duration {
    Duration::from_millis(rand::random_range(0..=cap.as_millis() as u64))
}

async fn send(socket: &mut Socket, message: FromPilot) -> Result<(), ConnectionError> {
    send_value(socket, &message).await
}

async fn send_value(
    socket: &mut Socket,
    message: &impl serde::Serialize,
) -> Result<(), ConnectionError> {
    let payload = serde_json::to_string(message).map_err(|_| ConnectionError::Message)?;
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(ConnectionError::Message);
    }
    timeout(WRITE_TIMEOUT, socket.send(Message::Text(payload.into())))
        .await
        .map_err(|_| ConnectionError::Closed)?
        .map_err(|_| ConnectionError::Closed)
}

async fn flush_pong(socket: &mut Socket) -> Result<(), ConnectionError> {
    // Tungstenite queues a pong when it receives a ping.
    timeout(WRITE_TIMEOUT, socket.flush())
        .await
        .map_err(|_| ConnectionError::Closed)?
        .map_err(|_| ConnectionError::Closed)
}

pub async fn public_gateway_addresses(url: &Url) -> io::Result<Vec<SocketAddr>> {
    let host = url.domain().ok_or(io::ErrorKind::InvalidInput)?;
    let port = url
        .port_or_known_default()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let addresses: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !gateway_ip_allowed(address.ip()))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(addresses)
}

fn gateway_ip_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_private())
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return gateway_ip_allowed(IpAddr::V4(mapped));
            }
            !(ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local())
        }
    }
}

impl Link {
    async fn connect(
        &self,
        tls: Arc<ClientConfig>,
        hosted: Option<HostedHello<'_>>,
        fleet_operations: bool,
        fleet_reconcile_results: bool,
        restrict_gateway_addresses: bool,
    ) -> Result<(Socket, bool, Option<HostedSession>, bool), ConnectionError> {
        if self.url.scheme() != "wss" {
            return Err(ConnectionError::Connect);
        }
        let mut request = self
            .url
            .as_str()
            .into_client_request()
            .map_err(|_| ConnectionError::Connect)?;
        request.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            if hosted.is_some() {
                "paperplanes.pilot.v1, paperplanes.pilot.v0"
            } else {
                SUBPROTOCOL
            }
            .parse()
            .expect("static header"),
        );
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_MESSAGE_BYTES));
        let (mut socket, response) = if restrict_gateway_addresses {
            let addresses = public_gateway_addresses(&self.url)
                .await
                .map_err(|_| ConnectionError::Connect)?;
            let stream = TcpStream::connect(addresses.as_slice())
                .await
                .map_err(|_| ConnectionError::Connect)?;
            stream
                .set_nodelay(true)
                .map_err(|_| ConnectionError::Connect)?;
            client_async_tls_with_config(
                request,
                stream,
                Some(config),
                Some(Connector::Rustls(tls)),
            )
            .await
        } else {
            connect_async_tls_with_config(request, Some(config), true, Some(Connector::Rustls(tls)))
                .await
        }
        .map_err(|_| ConnectionError::Connect)?;
        let protocol = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok());
        let reconciliation_nonce = uuid::Uuid::new_v4().to_string();
        let hosted = match (protocol, hosted) {
            (Some(hosted::SUBPROTOCOL), Some(hello)) => {
                let capabilities: Vec<_> = hello
                    .capabilities
                    .iter()
                    .copied()
                    .chain(self.capabilities.iter().map(|op| op.as_str()))
                    .collect();
                send_value(
                    &mut socket,
                    &json!({
                        "type": "hello",
                        "identity": self.identity,
                        "host_id": hello.host_id,
                        "versions": ["v1", VERSION],
                        "capabilities": capabilities,
                        "runtime_contract_revision": hello.runtime_revision,
                        "reconciliation_nonce": reconciliation_nonce,
                        "revocation_sequence": hello.revocation_sequence,
                        "pilot_version": self.pilot_version,
                        "create_credit": hosted::CREATE_CREDIT,
                        "usage_event_credit": hosted::USAGE_EVENT_CREDIT,
                        "cert_renewal": self.renewal.is_some(),
                    }),
                )
                .await?;
                Some(hello)
            }
            (Some(SUBPROTOCOL), _) => {
                let hello = FromPilot::Hello {
                    identity: self.identity.clone(),
                    versions: vec![VERSION.into()],
                    capabilities: self.capabilities.clone(),
                    allowed_ops: Some(self.capabilities.clone()),
                    allowed_profiles: Some(self.allowed_profiles.clone()),
                    pilot_version: self.pilot_version.into(),
                    cert_renewal: self.renewal.is_some(),
                };
                if fleet_operations {
                    let mut hello =
                        serde_json::to_value(hello).map_err(|_| ConnectionError::Message)?;
                    let capabilities = hello["capabilities"]
                        .as_array_mut()
                        .ok_or(ConnectionError::Message)?;
                    capabilities.push(json!("fleet.operations.v1"));
                    if fleet_reconcile_results {
                        capabilities.push(json!("fleet.reconcile-results.v1"));
                    }
                    send_value(&mut socket, &hello).await?;
                } else {
                    send(&mut socket, hello).await?;
                }
                None
            }
            _ => return Err(ConnectionError::Negotiation),
        };
        for _ in 0..MAX_MESSAGES_PER_SECOND {
            match socket.next().await {
                Some(Ok(Message::Text(text))) if hosted.is_some() => {
                    let hello = hosted.as_ref().expect("hosted hello");
                    let ack: hosted::HelloAck =
                        serde_json::from_str(&text).map_err(|_| ConnectionError::Negotiation)?;
                    let renewal = ack.cert_renewal;
                    let session = HostedSession::negotiated(hello, ack, reconciliation_nonce)?;
                    return Ok((socket, renewal, Some(session), false));
                }
                Some(Ok(Message::Text(text))) => match serde_json::from_str(&text) {
                    Ok(FromConsole::HelloAck {
                        version,
                        cert_renewal,
                    }) if version == VERSION => {
                        #[derive(Deserialize)]
                        struct FleetAck {
                            #[serde(default)]
                            fleet_reconcile_results: bool,
                        }
                        let durable_results = fleet_operations
                            && fleet_reconcile_results
                            && serde_json::from_str::<FleetAck>(&text)
                                .is_ok_and(|ack| ack.fleet_reconcile_results);
                        return Ok((socket, cert_renewal, None, durable_results));
                    }
                    _ => return Err(ConnectionError::Negotiation),
                },
                Some(Ok(Message::Ping(_))) => flush_pong(&mut socket).await?,
                Some(Ok(Message::Pong(_))) => {}
                _ => return Err(ConnectionError::Negotiation),
            }
        }
        Err(ConnectionError::Negotiation)
    }

    pub async fn run(
        &self,
        handler: &impl Handler,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), HandlerError> {
        self.run_with_control(handler, shutdown, LinkControl::channel().0)
            .await
    }

    pub async fn run_with_control(
        &self,
        handler: &impl Handler,
        shutdown: watch::Receiver<bool>,
        control: LinkControl,
    ) -> Result<(), HandlerError> {
        let mut earlier = HostedPending::default();
        let result = self
            .keep_connected(handler, shutdown, control, &mut earlier)
            .await;
        // Their outcome is recorded before Pilot ends.
        while earlier.next().await.is_some() {}
        result
    }

    /// A request can take half an hour. It goes on in `earlier` after its connection was
    /// lost, and the next connection does not wait for it.
    async fn keep_connected<'a>(
        &self,
        handler: &'a impl Handler,
        mut shutdown: watch::Receiver<bool>,
        mut control: LinkControl,
        earlier: &mut HostedPending<'a>,
    ) -> Result<(), HandlerError> {
        let mut backoff = BACKOFF_MIN;
        let mut tls = self.tls.clone();
        let mut validity = self.renewal.as_ref().map(Renewal::validity);
        let mut candidate: Option<(Credentials, Option<RenewalReply>)> = None;
        let mut retry_after = Instant::now();
        let mut fleet_heartbeat = FleetHeartbeat::default();
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            while earlier.lanes.iter().sum::<usize>() >= EARLIER_REQUESTS {
                tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    _ = earlier.next() => {}
                }
            }
            let attempt_tls = candidate.as_ref().map_or(&tls, |(pair, _)| &pair.tls);
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = handler.prepare_hosted_session() => {}
                () = earlier.keep_running() => {}
            }
            let connected = tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                result = timeout(CONNECT_TIMEOUT, self.connect(attempt_tls.clone(), handler.hosted_hello(), handler.fleet_operations(), handler.fleet_reconcile_results(), handler.restrict_gateway_addresses())) => {
                    result.unwrap_or(Err(ConnectionError::Connect))
                }
                () = earlier.keep_running() => Err(ConnectionError::Connect),
            };
            let connected = connected.and_then(|(socket, renewal, hosted, durable_results)| {
                if hosted
                    .as_ref()
                    .is_some_and(|session| !handler.begin_hosted_session(session.epoch))
                {
                    return Err(ConnectionError::Negotiation);
                }
                Ok((socket, renewal, hosted, durable_results))
            });
            let connected = if let Some((pair, reply)) = candidate.take() {
                let renewal = self.renewal.as_ref().expect("configured renewal");
                match connected.and_then(|session| {
                    renewal.promote(&pair)?;
                    Ok(session)
                }) {
                    Ok(session) => {
                        tracing::info!("Pilot certificate renewed");
                        if let Some(reply) = reply {
                            let _ = reply.send(Ok(()));
                        }
                        tls = pair.tls;
                        validity = Some(pair.validity);
                        Ok(session)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Pilot credential trial failed; reconnecting with the previous pair");
                        if let Some(reply) = reply {
                            let _ = reply.send(Err("new certificate did not complete the console connection and promotion"));
                        }
                        retry_after = Instant::now() + RENEWAL_RETRY;
                        continue;
                    }
                }
            } else {
                connected
            };
            let error = match connected {
                Ok((mut socket, cert_renewal, hosted, durable_results)) => {
                    tracing::info!("console session established");
                    let started = Instant::now();
                    let mut ingress = Ingress::default();
                    let (disconnect, disconnected) = watch::channel(());
                    let cancellation = Cancellation {
                        disconnected,
                        shutdown: shutdown.clone(),
                    };
                    let mut pending = PendingRequests {
                        earlier: std::mem::take(earlier),
                        ..PendingRequests::default()
                    };
                    let renewal = self.renewal.as_ref().zip(validity).filter(|_| cert_renewal);
                    control.status.send_replace(LinkStatus {
                        connected: true,
                        renewal_supported: renewal.is_some(),
                        hosted_reconciled: false,
                    });
                    let mut forced = None;
                    let result = tokio::select! {
                        biased;
                        _ = async { validity.expect("configured validity").wait_for_expiry().await }, if validity.is_some() => {
                            Err(ConnectionError::CertificateExpired)
                        }
                        result = session(
                            &mut socket,
                            handler,
                            &mut pending,
                            &mut shutdown,
                            &cancellation,
                            &mut ingress,
                            &mut fleet_heartbeat,
                            &control.status,
                            hosted,
                            durable_results,
                            validity.map(|validity| validity.expires_at),
                            SessionRenewal {
                                session: renewal.map(|(renewal, validity)| RenewalSession::new(renewal, &self.identity, validity, retry_after)),
                                requests: &mut control.requests,
                                forced: &mut forced,
                            },
                        ) => result,
                    };
                    control.status.send_replace(LinkStatus::default());
                    while let Ok(reply) = control.requests.try_recv() {
                        let _ = reply.send(Err("console disconnected during certificate renewal"));
                    }
                    drop(disconnect);
                    drop(socket);
                    *earlier = pending.earlier;
                    earlier.append(pending.hosted);
                    // Keep polling a dispatched mutation so its outcome is audited.
                    let drained = if let Some(pending) = pending.legacy {
                        tokio::select! {
                            response = pending => {
                                response.map(|response| ingress.record_response(&response))
                            }
                            () = earlier.keep_running() => Ok(()),
                        }
                    } else {
                        Ok(())
                    };
                    ingress.flush(
                        handler,
                        matches!(result, Err(ConnectionError::IngressLimit)),
                    )?;
                    drained?;
                    if started.elapsed() >= HEARTBEAT_TIMEOUT {
                        backoff = BACKOFF_MIN;
                    }
                    match result {
                        Ok(None) => return Ok(()),
                        Ok(Some(credentials)) => {
                            tracing::info!("reconnecting to verify the new Pilot certificate");
                            candidate = Some((credentials, forced.take()));
                            backoff = BACKOFF_MIN;
                            continue;
                        }
                        Err(ConnectionError::HostedCapabilitiesChanged) => {
                            tracing::info!("reconnecting to advertise updated hosted capabilities");
                            backoff = BACKOFF_MIN;
                            continue;
                        }
                        Err(ConnectionError::Handler(error)) => return Err(error),
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };
            let delay = jittered_backoff(backoff);
            tracing::warn!(%error, retry_ms = delay.as_millis() as u64, "console reconnect scheduled");
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = tokio::time::sleep(delay) => {}
                () = earlier.keep_running() => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }
}

struct SessionRenewal<'a, 'b> {
    session: Option<RenewalSession<'a>>,
    requests: &'b mut mpsc::Receiver<RenewalReply>,
    forced: &'b mut Option<RenewalReply>,
}

#[derive(Default)]
struct PendingRequests<'a> {
    legacy: Pending<'a>,
    hosted: HostedPending<'a>,
    /// Of earlier connections. Nobody waits for their answers any more: the Console asks for
    /// the result, or sends the same order again.
    earlier: HostedPending<'a>,
}

impl PendingRequests<'_> {
    /// Whether this order may have been carried out before, so that `busy` is no refusal of it.
    /// One that can't be recognised always may have. Orders that were answered or came before a
    /// restart are not known here, so the Console has to remember what it did not get to know.
    fn may_have_run(&self, op: HostedOp, key: Option<&str>) -> bool {
        !op.only_reads()
            && key.is_none_or(|key| self.hosted.may_know(op, key) || self.earlier.may_know(op, key))
    }
}

struct HostedSession {
    host_id: String,
    epoch: u64,
    capabilities: Vec<String>,
    inventory_sequence: u64,
    reconciliation_nonce: String,
    reconciled: bool,
    signed_watermark: bool,
    busy: [bool; hosted::LANES],
    advertised_capabilities: Vec<&'static str>,
    placement_boot_id: Option<Uuid>,
    placement_receipts: HashSet<String>,
}

impl HostedSession {
    fn negotiated(
        hello: &HostedHello<'_>,
        ack: hosted::HelloAck,
        nonce: String,
    ) -> Result<Self, ConnectionError> {
        if !ack.valid(hello) || !hello.capabilities.contains(&hosted::AUTHORITY_CAPABILITY) {
            return Err(ConnectionError::Negotiation);
        }
        let placement_boot_id = if ack
            .capabilities
            .iter()
            .any(|cap| cap == PLACEMENT_CAPABILITY)
        {
            Some(
                hello
                    .placement_boot_id
                    .ok_or(ConnectionError::Negotiation)?,
            )
        } else {
            None
        };
        Ok(Self {
            host_id: hello.host_id.to_owned(),
            epoch: ack.session_epoch,
            capabilities: ack.capabilities,
            inventory_sequence: 0,
            reconciliation_nonce: nonce,
            reconciled: false,
            signed_watermark: false,
            busy: [false; hosted::LANES],
            advertised_capabilities: hello.capabilities.clone(),
            placement_boot_id,
            placement_receipts: HashSet::new(),
        })
    }

    fn supports(&self, op: HostedOp) -> bool {
        self.has_capability(op.capability())
    }

    fn has_capability(&self, capability: &str) -> bool {
        self.capabilities
            .iter()
            .any(|feature| feature == capability)
    }

    /// Only something new to offer needs a new handshake, because the Console admits no
    /// sandboxes for a while after one. An offer can also go away, for example when the last
    /// sleeping sandbox of a server without sleep wakes. An order for it is then refused.
    fn needs_new_hello(&self, hello: &HostedHello<'_>) -> bool {
        hello
            .capabilities
            .iter()
            .any(|feature| !self.advertised_capabilities.contains(feature))
            || (self.placement_boot_id.is_some()
                && self.placement_boot_id != hello.placement_boot_id)
    }

    fn reports_image_check(&self) -> bool {
        self.has_capability(IMAGE_CHECK_CAPABILITY) && self.has_capability(CAPACITY_CAPABILITY)
    }

    fn add_placement(&self, snapshot: &mut Value, confirmation: Option<Value>) {
        let Some(boot) = self.placement_boot_id else {
            return;
        };
        snapshot["placement_boot_id"] = json!(boot);
        // A Console that did not accept the capability closes the connection over
        // a field it does not know.
        if self.has_capability(PLACEMENT_CONFIRMATION_CAPABILITY)
            && let Some(confirmation) = confirmation
            && confirmation["boot_id"] == snapshot["placement_boot_id"]
        {
            snapshot["placement_confirmation"] = confirmation;
        }
    }

    fn placement_reconciliation_matches(&self, ack: &hosted::ReconcileAck) -> bool {
        match (
            &self.placement_boot_id,
            &ack.placement_boot_id,
            &ack.placement_orders,
        ) {
            (None, None, None) => true,
            (Some(boot), Some(ack_boot), Some(orders)) => {
                let ids: HashSet<_> = orders.iter().collect();
                boot == ack_boot
                    && orders.len() <= 1000
                    && ids.len() == orders.len()
                    && ids.len() == self.placement_receipts.len()
                    && ids
                        .into_iter()
                        .all(|id| self.placement_receipts.contains(id))
            }
            _ => false,
        }
    }

    fn reconciliation_matches(
        &self,
        ack: &hosted::ReconcileAck,
        verified: impl FnOnce(u64, &str, u64, &str) -> bool,
    ) -> bool {
        ack.kind == "host.reconcile.ack"
            && ack.session_epoch == self.epoch
            && ack.host_id == self.host_id
            && (1..=self.inventory_sequence).contains(&ack.inventory_sequence)
            && !self.busy[hosted::ACCESS_LANE]
            && self.placement_reconciliation_matches(ack)
            && self.signed_watermark
            && verified(
                self.epoch,
                &self.reconciliation_nonce,
                ack.revocation_sequence,
                &ack.revocation_watermark,
            )
    }

    async fn receive<'a>(
        &mut self,
        socket: &mut Socket,
        text: &str,
        handler: &'a impl Handler,
        requests: &mut PendingRequests<'a>,
        cancellation: &Cancellation,
        status: &watch::Sender<LinkStatus>,
    ) -> Result<bool, ConnectionError> {
        #[derive(Deserialize)]
        struct Frame {
            #[serde(rename = "type")]
            kind: String,
        }
        let frame: Frame = serde_json::from_str(text).map_err(|_| ConnectionError::Message)?;
        if handler.datacenter_host() && datacenter_frame(&frame.kind, text) {
            if let Some(answer) = handler
                .datacenter_frame(
                    text,
                    self.epoch,
                    &self.reconciliation_nonce,
                    self.reconciled,
                )
                .await
            {
                send_value(socket, &answer).await?;
            }
            return Ok(true);
        }
        match frame.kind.as_str() {
            "host.operation.request" => return Err(ConnectionError::LegacyHostOperation),
            "host.operation.request.v2" => {
                let message = serde_json::from_str::<Value>(text).ok();
                let id = message
                    .as_ref()
                    .and_then(|frame| Uuid::parse_str(frame["command"]["id"].as_str()?).ok());
                let has_statements = message
                    .as_ref()
                    .is_some_and(|frame| frame["command"].get("release_statements").is_some());
                let outcome = if !self.has_capability(OPERATIONS_CAPABILITY)
                    || !self.has_capability(HEALTH_CAPABILITY)
                    || !self.supports(HostedOp::List)
                {
                    Err("host_operations_not_negotiated")
                } else if has_statements && !self.has_capability(SIGNED_RELEASES_CAPABILITY) {
                    Err("signed_releases_not_negotiated")
                } else if !self.reconciled {
                    Err("host_not_reconciled")
                } else {
                    handler.host_operation(text, self.epoch)
                };
                let mut response = json!({"type": "host.operation.response.v2",
                    "session_epoch": self.epoch, "host_id": self.host_id, "id": id});
                match outcome {
                    Ok(disposition) => response["disposition"] = json!(disposition),
                    Err(code) => {
                        response["disposition"] = json!("rejected");
                        response["code"] = json!(code);
                    }
                }
                send_value(socket, &response).await?;
            }
            "host.signers.ack" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Ack {
                    #[serde(rename = "type")]
                    _kind: String,
                    session_epoch: u64,
                    signer_set_sha256: String,
                    kid: String,
                }
                let ack: Ack = serde_json::from_str(text).map_err(|_| ConnectionError::Message)?;
                if !self.has_capability(SIGNER_FENCE_CAPABILITY) || ack.session_epoch != self.epoch
                {
                    return Err(ConnectionError::Message);
                }
                handler.hosted_signer_ack(&ack.signer_set_sha256, &ack.kid);
            }
            "hosted.request" => {
                let mut request: HostedRequest =
                    serde_json::from_str(text).map_err(|_| ConnectionError::Message)?;
                request.placement = self.has_capability(PLACEMENT_CAPABILITY);
                if request.session_epoch != self.epoch
                    || (request.signer_set_version.is_some()
                        && !self.has_capability(SIGNER_FENCE_CAPABILITY))
                    || !valid_identifier(&request.id)
                    || !handler.hosted_request_id_valid(&request.id)
                {
                    return Err(ConnectionError::Message);
                }
                let lane = request.op.lane();
                let key = request.order_key();
                let earlier = &requests.earlier;
                let denial = if !self.supports(request.op)
                    || (request.requires_type_capability()
                        && !self.has_capability(TYPES_CAPABILITY))
                    || (request.requires_power_capability()
                        && !self.has_capability(POWER_CAPABILITY))
                {
                    Some(ErrorCode::UnsupportedOp)
                } else if self.busy[lane]
                    || (request.op.placement_reconciliation()
                        && !self.reconciled
                        && self.placement_receipts.len() >= 1000
                        && !self.placement_receipts.contains(&request.id))
                    || (request.op.requires_reconciliation()
                        && (!self.reconciled || self.busy[hosted::ACCESS_LANE]))
                    || (earlier.lanes[lane] != 0 && !hosted::runs_beside_earlier(lane))
                    || (request.op.requires_reconciliation()
                        && earlier.lanes[hosted::ACCESS_LANE] != 0)
                    || earlier.runs(request.op, key.as_deref())
                {
                    Some(ErrorCode::Busy)
                } else {
                    None
                };
                if let Some(code) = denial {
                    // The Console waits for an order that may have run. Any other one it can
                    // send again.
                    let sent = matches!(code, ErrorCode::Busy)
                        && requests.may_have_run(request.op, key.as_deref());
                    send_value(socket, &request.response(Err((code, sent)))).await?;
                } else {
                    self.busy[lane] = true;
                    let received_ms = unix_ms();
                    let received_at = StdInstant::now();
                    let cancellation = cancellation.clone();
                    requests.hosted.push(
                        request.op,
                        key,
                        Box::pin(async move {
                            handler
                                .handle_hosted(request, received_ms, received_at, &cancellation)
                                .await
                        }),
                    );
                }
            }
            "host.authority.challenge" => {
                let request: HostAuthorityChallenge =
                    serde_json::from_str(text).map_err(|_| ConnectionError::Message)?;
                let proof = handler
                    .hosted_authority_proof(&request, self.epoch, &self.reconciliation_nonce)
                    .ok_or(ConnectionError::Message)?;
                send_value(socket, &proof).await?;
                self.signed_watermark |= request.path == "/authorize/watermark";
            }
            "host.reconcile.ack" => {
                let ack: hosted::ReconcileAck =
                    serde_json::from_str(text).map_err(|_| ConnectionError::Message)?;
                if !handler.hosted_placement_ready()
                    || !self.reconciliation_matches(&ack, |epoch, nonce, through, proof| {
                        handler.hosted_revocations_verified(epoch, nonce, through, proof)
                    })
                {
                    return Err(ConnectionError::Message);
                }
                self.reconciled = true;
                status.send_modify(|state| state.hosted_reconciled = true);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// Frames of the bounded data center lane. Everything else keeps its usual checks.
fn datacenter_frame(kind: &str, text: &str) -> bool {
    let field = |path: &str| {
        serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|frame| frame.pointer(path)?.as_str().map(str::to_owned))
    };
    match kind {
        "host.datacenter.activate.v1" | "host.operation.datacenter.receipt.v1" => true,
        "host.authority.challenge" => {
            field("/path").as_deref() == Some("/authorize/datacenter-activation")
        }
        "host.operation.request.v2" => {
            field("/command/kind").is_some_and(|kind| kind.starts_with("datacenter_"))
        }
        _ => false,
    }
}

#[derive(Default)]
struct AssessmentDelivery {
    response: Option<String>,
    heartbeat: Option<u32>,
}

impl AssessmentDelivery {
    fn response_sent(&mut self, id: Option<String>) {
        if id.is_some() {
            self.response = id;
        }
    }

    fn heartbeat_sent(&mut self, seq: u32) {
        if self.response.is_some() {
            self.heartbeat = Some(seq);
        }
    }

    fn heartbeat_acknowledged(&mut self, seq: u32) -> bool {
        if self.heartbeat == Some(seq) {
            self.clear();
            true
        } else {
            false
        }
    }

    fn later_assessment(&mut self, request: &RawValue) -> bool {
        let later = self.response.as_ref().is_some_and(|sent| {
            serde_json::from_str::<pilot_proto::Request>(request.get()).is_ok_and(|next| {
                next.op == Op::HostAssess.as_str()
                    && &next.id != sent
                    && valid_identifier(&next.id)
                    && next.deadline_ms > unix_ms()
                    && next.approval.is_none()
                    && pilot_proto::Params::parse(Op::HostAssess, &next.params).is_ok()
            })
        });
        if later {
            self.clear();
        }
        later
    }

    fn clear(&mut self) {
        self.response = None;
        self.heartbeat = None;
    }
}

#[allow(clippy::too_many_arguments)]
async fn session<'a>(
    socket: &mut Socket,
    handler: &'a impl Handler,
    pending: &mut PendingRequests<'a>,
    shutdown: &mut watch::Receiver<bool>,
    cancellation: &Cancellation,
    ingress: &mut Ingress,
    fleet_heartbeat: &mut FleetHeartbeat,
    status: &watch::Sender<LinkStatus>,
    mut hosted: Option<HostedSession>,
    durable_results: bool,
    certificate_expires_at_unix: Option<u64>,
    mut renewal: SessionRenewal<'_, '_>,
) -> Result<Option<Credentials>, ConnectionError> {
    let now = Instant::now();
    let initial_interval = fleet_heartbeat.interval(now);
    let mut tick = interval_at(now + initial_interval, HEARTBEAT_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ingress_tick = interval_at(Instant::now() + INGRESS_WINDOW, INGRESS_WINDOW);
    ingress_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut assessment_delivery = AssessmentDelivery::default();
    let mut next_seq = 0_u32;
    let mut heartbeat = None;
    let health = hosted
        .as_ref()
        .filter(|session| session.has_capability(HEALTH_CAPABILITY))
        .map(|session| HealthReport {
            certificate_expires_at_unix,
            operations: session.has_capability(OPERATIONS_CAPABILITY),
            recovery: session.has_capability(BACKUP_CAPABILITY),
        });
    let capacity = hosted
        .as_ref()
        .is_some_and(|session| session.has_capability(CAPACITY_CAPABILITY));
    let power = hosted
        .as_ref()
        .is_some_and(|session| session.has_capability(POWER_CAPABILITY));
    let mut report = hosted
        .as_ref()
        .filter(|session| session.supports(HostedOp::List))
        .map(|session| handler.hosted_report(session.epoch, 1, health, capacity, power));
    // Runs while the newest report says that the image is being checked.
    let mut image_check = None;
    // A create was refused while a report was being measured, maybe before the refusal.
    let mut report_again = false;
    let mut feature_probe = hosted
        .as_ref()
        .filter(|session| !session.supports(HostedOp::List))
        .map(|_| handler.refresh_hosted_features());

    loop {
        // Both measure the server, one at a time. Left unpolled, the check would keep
        // its turn and the report would wait for it forever.
        if report.is_some() {
            image_check = None;
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(None),
            _ = ingress_tick.tick() => ingress.finish_window(handler)?,
            _ = tick.tick() => {
                if let Some(session) = &hosted {
                    if session.supports(HostedOp::List) && report.is_none() {
                        report = Some(handler.hosted_report(session.epoch, session.inventory_sequence + 1, health, capacity, power));
                    } else if !session.supports(HostedOp::List) && feature_probe.is_none() {
                        feature_probe = Some(handler.refresh_hosted_features());
                    }
                }
                if let Some((_, sent)) = heartbeat {
                    if Instant::now() - sent >= HEARTBEAT_TIMEOUT {
                        return Err(ConnectionError::Heartbeat);
                    }
                } else {
                    send(socket, FromPilot::Heartbeat { seq: next_seq }).await?;
                    if hosted.is_none() {
                        fleet_heartbeat.observe(handler.fleet_operation_state(), Instant::now());
                        for progress in handler.fleet_progress(durable_results) {
                            send_value(socket, &progress).await?;
                        }
                    }
                    heartbeat = Some((next_seq, Instant::now()));
                    assessment_delivery.heartbeat_sent(next_seq);
                    next_seq = next_seq.wrapping_add(1);
                }
                tick.reset_after(fleet_heartbeat.interval(Instant::now()));
            }
            Some(reply) = renewal.requests.recv() => {
                match &mut renewal.session {
                    Some(session) if renewal.forced.as_ref().is_none_or(|reply| reply.is_closed()) => {
                        *renewal.forced = Some(reply);
                        if !session.pending() {
                            if let Some(message) = session.request() {
                                send(socket, message).await?;
                            } else if let Some(reply) = renewal.forced.take() {
                                let _ = reply.send(Err("could not generate certificate renewal request"));
                            }
                        }
                    }
                    Some(_) => { let _ = reply.send(Err("certificate renewal is already in progress")); }
                    None => { let _ = reply.send(Err("certificate renewal is unavailable in this console session")); }
                }
            }
            _ = async { renewal.session.as_ref().expect("configured renewal").wait().await }, if renewal.session.is_some() => {
                if let Some(message) = renewal.session.as_mut().expect("configured renewal").request() {
                    send(socket, message).await?;
                }
            }
            frame = socket.next() => {
                let frame = match frame {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Err(ConnectionError::Closed),
                    Some(Ok(frame)) => frame,
                };
                if !ingress.admit(Instant::now())? {
                    continue;
                }
                match frame {
                    Message::Text(text) => {
                        if let Some(session) = &mut hosted
                            && session.receive(socket, &text, handler, pending, cancellation, status).await?
                        {
                            continue;
                        }
                        if hosted.is_none() && handler.fleet_operations() {
                            #[derive(Deserialize)]
                            struct MessageType {
                                #[serde(rename = "type")]
                                kind: String,
                                operation_id: Option<Uuid>,
                            }
                            if let Ok(message) = serde_json::from_str::<MessageType>(&text)
                                && (message.kind == "fleet.operation.request"
                                    || (durable_results && message.kind == "fleet.operation.reconcile.ack"))
                            {
                                if !handler.fleet_operation(&text) {
                                    return Err(ConnectionError::Message);
                                }
                                if message.kind == "fleet.operation.request"
                                    && let Some(operation) = message.operation_id
                                    && fleet_heartbeat.request(operation, Instant::now())
                                {
                                    tick.reset_after(FLEET_HEARTBEAT_INTERVAL);
                                }
                                continue;
                            }
                        }
                        match serde_json::from_str(&text).map_err(|_| ConnectionError::Message)? {
                        FromConsole::Request { request } => {
                            if assessment_delivery.later_assessment(&request) {
                                handler.approved_report_delivered()?;
                            }
                            let received = Received { request, unix_ms: unix_ms(), instant: StdInstant::now() };
                            if pending.legacy.is_some() {
                                ingress.counts.busy += 1;
                                let response = handler.busy(received);
                                send(socket, FromPilot::Response { response }).await?;
                            } else {
                                let cancellation = cancellation.clone();
                                pending.legacy = Some(Box::pin(async move {
                                    handler.handle(received, &cancellation).await
                                }));
                            }
                        }
                        FromConsole::HeartbeatAck { seq } => {
                            if heartbeat.is_some_and(|(pending, _)| pending == seq) {
                                heartbeat = None;
                                if assessment_delivery.heartbeat_acknowledged(seq) {
                                    handler.approved_report_delivered()?;
                                }
                            }
                        }
                        FromConsole::CertRenewalResponse { request_id, cert_chain_pem } => {
                            if let Some(session) = renewal.session.as_mut()
                                && let Some(result) = session.receive(request_id, cert_chain_pem.as_deref())
                            {
                                match result {
                                    Ok(credentials) => return Ok(Some(credentials)),
                                    Err(reason) => {
                                        if let Some(reply) = renewal.forced.take() {
                                            let _ = reply.send(Err(reason));
                                        }
                                    }
                                }
                            }
                        }
                        FromConsole::HelloAck { .. } => return Err(ConnectionError::Message),
                        }
                    }
                    Message::Ping(_) => flush_pong(socket).await?,
                    Message::Pong(_) => {}
                    _ => return Err(ConnectionError::Message),
                }
            }
            response = async { pending.legacy.as_mut().expect("pending request").await }, if pending.legacy.is_some() => {
                pending.legacy = None;
                let response = response?;
                ingress.record_response(&response);
                let approved_id = matches!(response.outcome, pilot_proto::Outcome::ApprovedReport { .. })
                    .then(|| response.id.clone()).flatten();
                send(socket, FromPilot::Response { response }).await?;
                assessment_delivery.response_sent(approved_id);

            }
            Some((lane, response)) = pending.hosted.next(), if !pending.hosted.is_empty() => {
                let session = hosted.as_mut().expect("hosted request");
                session.busy[lane] = false;
                let type_put = response["op"] == HostedOp::TypePut.as_str() && response["status"] == "ok";
                // A runtime that restarted may refuse creates before the next report is due.
                let create_refused = response["op"] == HostedOp::Create.as_str()
                    && response["status"] == "error"
                    && session.reports_image_check();
                if matches!(response["op"].as_str(), Some("runtime.hosted.confirm" | "runtime.hosted.supersede")) {
                    if session.reconciled && !handler.hosted_placement_ready() {
                        session.reconciled = false;
                        session.placement_receipts.clear();
                        status.send_modify(|state| state.hosted_reconciled = false);
                    }
                    if !session.reconciled && response["status"] == "ok"
                        && let Some(id) = response["id"].as_str()
                    {
                        session.placement_receipts.insert(id.to_owned());
                    }
                }
                send_value(socket, &response).await?;
                pending.hosted.answered();
                if create_refused && report.is_some() {
                    report_again = true;
                } else if (type_put || create_refused) && session.supports(HostedOp::List) {
                    report = Some(handler.hosted_report(session.epoch, session.inventory_sequence + 1, health, capacity, power));
                }
            }
            Some(_) = pending.earlier.next(), if !pending.earlier.is_empty() => {}
            _ = async { feature_probe.as_mut().expect("pending feature probe").await }, if feature_probe.is_some() => {
                feature_probe = None;
                let session = hosted.as_ref().expect("hosted feature probe");
                if handler.hosted_hello().is_some_and(|hello| session.needs_new_hello(&hello)) {
                    return Err(ConnectionError::HostedCapabilitiesChanged);
                }
            }
            _ = async { image_check.as_mut().expect("pending image check").await }, if image_check.is_some() => {
                image_check = None;
                let session = hosted.as_ref().expect("hosted image check");
                report = Some(handler.hosted_report(session.epoch, session.inventory_sequence + 1, health, capacity, power));
            }
            message = async { report.as_mut().expect("pending report").await }, if report.is_some() => {
                report = None;
                let mut snapshot = message?;
                let session = hosted.as_mut().expect("hosted report");
                if handler.hosted_hello().is_some_and(|hello| session.needs_new_hello(&hello)) {
                    return Err(ConnectionError::HostedCapabilitiesChanged);
                }
                session.add_placement(&mut snapshot, handler.hosted_placement_confirmation());
                if session.has_capability(SIGNER_REPORT_CAPABILITY)
                    && let Some(active) = handler.hosted_signer_set()
                {
                    snapshot["active_signer_set"] = json!(active);
                }
                let image = handler.hosted_image_check().filter(|_| session.reports_image_check());
                if let Some(image) = image {
                    snapshot["image_check"] = json!(image);
                }
                image_check =
                    (image == Some("checking")).then(|| handler.hosted_image_check_ended());
                // The runtime can begin to count sandboxes in S3 after the hello. The Console
                // closes a connection over a field that the hello didn't offer.
                if !session.has_capability(SLEEP_STORAGE_CAPABILITY)
                    && let Some(power) = snapshot.get_mut("power").and_then(Value::as_object_mut)
                {
                    power.remove("in_storage");
                }
                send_value(socket, &snapshot).await?;
                session.inventory_sequence += 1;
                if std::mem::take(&mut report_again) {
                    report = Some(handler.hosted_report(session.epoch, session.inventory_sequence + 1, health, capacity, power));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_ack_only_delivers_the_report_on_its_own_session_in_order() {
        let mut delivery = AssessmentDelivery::default();
        delivery.heartbeat_sent(12);
        delivery.response_sent(Some("first".into()));
        assert!(!delivery.heartbeat_acknowledged(12));
        assert!(!AssessmentDelivery::default().heartbeat_acknowledged(13));
        delivery.heartbeat_sent(13);
        assert!(!delivery.heartbeat_acknowledged(14));
        assert!(delivery.heartbeat_acknowledged(13));
        assert!(!delivery.heartbeat_acknowledged(13));
    }

    #[test]
    fn only_data_center_frames_use_the_data_center_lane() {
        for (kind, text, expected) in [
            ("host.datacenter.activate.v1", "{}", true),
            ("host.operation.datacenter.receipt.v1", "{}", true),
            (
                "host.authority.challenge",
                r#"{"path":"/authorize/datacenter-activation"}"#,
                true,
            ),
            (
                "host.authority.challenge",
                r#"{"path":"/authorize/watermark"}"#,
                false,
            ),
            (
                "host.operation.request.v2",
                r#"{"command":{"kind":"datacenter_remove"}}"#,
                true,
            ),
            (
                "host.operation.request.v2",
                r#"{"command":{"kind":"upgrade"}}"#,
                false,
            ),
            ("hosted.request", "{}", false),
        ] {
            assert_eq!(super::datacenter_frame(kind, text), expected, "{text}");
        }
    }

    #[test]
    fn gateway_addresses_exclude_local_and_metadata_ranges() {
        for test in [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!gateway_ip_allowed(test.parse().unwrap()), "{test}");
        }
        assert!(gateway_ip_allowed("192.0.2.1".parse().unwrap()));
    }
    #[test]
    fn missing_fleet_progress_returns_to_idle_cadence() {
        let mut heartbeat = super::FleetHeartbeat::default();
        let first = super::Uuid::from_u128(1);
        let second = super::Uuid::from_u128(2);
        let started = super::Instant::now();
        assert!(heartbeat.request(first, started));
        assert_eq!(heartbeat.interval(started), super::FLEET_HEARTBEAT_INTERVAL);
        let observed = started + super::FLEET_HEARTBEAT_INTERVAL;
        heartbeat.observe(Some((first, true)), observed);
        let missing = observed + super::FLEET_HEARTBEAT_INTERVAL;
        heartbeat.observe(None, missing);
        assert_eq!(heartbeat.interval(missing), super::FLEET_HEARTBEAT_INTERVAL);
        assert!(!heartbeat.request(first, missing));
        let expired = observed + super::FLEET_PROGRESS_GRACE;
        assert_eq!(heartbeat.interval(expired), super::HEARTBEAT_INTERVAL);
        assert!(!heartbeat.request(first, expired));
        assert!(heartbeat.request(second, expired));
        heartbeat.observe(Some((first, false)), expired);
        assert_eq!(heartbeat.interval(expired), super::FLEET_HEARTBEAT_INTERVAL);
        assert!(!heartbeat.request(first, expired + super::FLEET_HEARTBEAT_INTERVAL));
        assert_eq!(
            heartbeat.interval(expired + super::FLEET_PROGRESS_GRACE),
            super::HEARTBEAT_INTERVAL
        );
        heartbeat.observe(Some((second, true)), expired);
        heartbeat.observe(Some((second, false)), expired);
        assert_eq!(heartbeat.interval(expired), super::HEARTBEAT_INTERVAL);
    }

    #[test]
    fn reconciliation_checks_the_session_bound_watermark_and_local_progress() {
        let handler_hello = super::HostedHello {
            host_id: "host",
            runtime_revision: "revision",
            capabilities: vec![super::hosted::AUTHORITY_CAPABILITY],
            ..Default::default()
        };
        let negotiation = serde_json::from_value(serde_json::json!({
            "type": "hello_ack", "version": "v1", "session_epoch": 3, "capabilities": [],
            "create_credit": 1, "usage_event_credit": 32,
        }))
        .unwrap();
        let mut session =
            super::HostedSession::negotiated(&handler_hello, negotiation, "test-session".into())
                .unwrap();
        session.inventory_sequence = 1;
        let mut ack: super::hosted::ReconcileAck = serde_json::from_value(serde_json::json!({
            "type": "host.reconcile.ack", "host_id": "host", "session_epoch": 3,
            "inventory_sequence": 1, "revocation_sequence": 1, "revocation_watermark": "proof-of-two",
        })).unwrap();
        let proof_check = |epoch, nonce: &str, through, proof: &str| {
            epoch == 3 && nonce == "test-session" && through == 2 && proof == "proof-of-two"
        };
        assert!(!session.reconciliation_matches(&ack, proof_check));
        ack.revocation_sequence = 2;
        assert!(!session.reconciliation_matches(&ack, proof_check));
        session.signed_watermark = true;
        assert!(session.reconciliation_matches(&ack, proof_check));
        ack.session_epoch = 2;
        assert!(!session.reconciliation_matches(&ack, proof_check));
    }

    use super::*;

    #[test]
    fn type_operations_have_independent_lanes_and_only_writes_wait_for_reconciliation() {
        let put = HostedOp::TypePut;
        let list = HostedOp::TypeList;
        assert_ne!(put.lane(), list.lane());
        for op in [
            HostedOp::Get,
            HostedOp::List,
            HostedOp::Create,
            HostedOp::Delete,
            HostedOp::SnapshotRestore,
            HostedOp::RevokeAccess,
            HostedOp::InstallSigners,
        ] {
            assert_ne!(put.lane(), op.lane());
            assert_ne!(list.lane(), op.lane());
        }
        assert!(put.requires_reconciliation());
        assert!(!list.requires_reconciliation());
    }

    #[tokio::test]
    async fn a_request_carries_whether_its_console_accepted_placement() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct Echo;
        #[async_trait]
        impl Handler for Echo {
            async fn handle(
                &self,
                _: Received,
                _: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _: Received) -> Response {
                panic!("unexpected busy response")
            }

            fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            async fn handle_hosted(
                &self,
                request: HostedRequest,
                _: u64,
                _: StdInstant,
                _: &Cancellation,
            ) -> Value {
                json!(request.placement)
            }
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (pilot, (_console, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .unwrap();
        let mut socket =
            WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                .await;
        let (_shutdown, shutdown) = watch::channel(false);
        let (_disconnect, disconnected) = watch::channel(());
        let cancellation = Cancellation {
            disconnected,
            shutdown,
        };
        let status = watch::channel(LinkStatus::default()).0;
        let hello = HostedHello {
            placement_boot_id: Some(Uuid::from_u128(1)),
            capabilities: vec![
                hosted::AUTHORITY_CAPABILITY,
                "hosted.lifecycle.v1",
                PLACEMENT_CAPABILITY,
            ],
            ..Default::default()
        };
        let request = json!({
            "type":"hosted.request","session_epoch":1,"id":"status-1",
            "op":"runtime.hosted.create_status","params":{},
        });
        for accepted in [
            &["hosted.lifecycle.v1"][..],
            &["hosted.lifecycle.v1", PLACEMENT_CAPABILITY],
        ] {
            let ack = serde_json::from_value(json!({
                "type":"hello_ack","version":"v1","session_epoch":1,"capabilities":accepted,
                "create_credit":1,"usage_event_credit":32,
            }))
            .unwrap();
            let mut session = HostedSession::negotiated(&hello, ack, "nonce".into()).unwrap();
            let mut pending = PendingRequests::default();
            session
                .receive(
                    &mut socket,
                    &request.to_string(),
                    &Echo,
                    &mut pending,
                    &cancellation,
                    &status,
                )
                .await
                .unwrap();
            let (_, reply) = pending.hosted.next().await.unwrap();
            assert_eq!(reply, json!(accepted.len() == 2));
        }
        // The Console cannot set it in the request.
        let mut forged = request;
        forged["placement"] = json!(true);
        assert!(serde_json::from_value::<HostedRequest>(forged).is_err());
    }

    #[tokio::test]
    async fn a_release_under_way_holds_up_only_releases() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct Never;
        #[async_trait]
        impl Handler for Never {
            async fn handle(
                &self,
                _: Received,
                _: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _: Received) -> Response {
                panic!("unexpected busy response")
            }

            fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            async fn handle_hosted(
                &self,
                _: HostedRequest,
                _: u64,
                _: StdInstant,
                _: &Cancellation,
            ) -> Value {
                std::future::pending().await
            }
        }

        const RELEASE: &str = "runtime.hosted.supersede";
        const CONFIRM: &str = "runtime.hosted.confirm";
        const REVOKE: &str = "runtime.hosted.revoke_access";
        const SIGNERS: &str = "runtime.hosted.install_signers";
        // Each on its own lane, so that only the first request can hold it up.
        const OTHERS: [&str; 5] = [
            "runtime.hosted.create",
            "runtime.hosted.place",
            "runtime.hosted.type_put",
            "runtime.hosted.wake",
            "runtime.hosted.create_status",
        ];
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (pilot, (console, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .unwrap();
        let mut socket =
            WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                .await;
        let mut console = WebSocketStream::from_raw_socket(console, Role::Server, None).await;
        let (_shutdown, shutdown) = watch::channel(false);
        let (_disconnect, disconnected) = watch::channel(());
        let cancellation = Cancellation {
            disconnected,
            shutdown,
        };
        let status = watch::channel(LinkStatus::default()).0;
        let capabilities = vec![
            hosted::AUTHORITY_CAPABILITY,
            "hosted.lifecycle.v1",
            "hosted.revocation.v1",
            "hosted.signers.v1",
            PLACEMENT_CAPABILITY,
            POWER_CAPABILITY,
            TYPES_CAPABILITY,
        ];
        let hello = HostedHello {
            placement_boot_id: Some(Uuid::from_u128(1)),
            capabilities: capabilities.clone(),
            ..Default::default()
        };
        // The access change comes last, because it holds up some of the others itself. By
        // then a start is under way too.
        for (first, held_up, goes_on, last) in [
            (RELEASE, &[RELEASE, CONFIRM][..], &OTHERS[..], REVOKE),
            (CONFIRM, &[RELEASE][..], &OTHERS[..], SIGNERS),
            (
                REVOKE,
                &[SIGNERS, OTHERS[0], OTHERS[1]][..],
                &OTHERS[4..],
                RELEASE,
            ),
        ] {
            let ack = serde_json::from_value(json!({
                "type":"hello_ack","version":"v1","session_epoch":1,"capabilities":capabilities,
                "create_credit":1,"usage_event_credit":32,
            }))
            .unwrap();
            let mut session = HostedSession::negotiated(&hello, ack, "nonce".into()).unwrap();
            session.reconciled = true;
            let mut pending = PendingRequests::default();
            let started = [first].into_iter().map(|op| (op, true));
            let refused = held_up.iter().map(|op| (*op, false));
            let others = goes_on.iter().copied().chain([last]).map(|op| (op, true));
            for (op, accepted) in started.chain(refused).chain(others) {
                let before = pending.hosted.open.len();
                let request = json!({
                    "type":"hosted.request","session_epoch":1,"id":op,"op":op,"params":{},
                });
                session
                    .receive(
                        &mut socket,
                        &request.to_string(),
                        &Never,
                        &mut pending,
                        &cancellation,
                        &status,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    pending.hosted.open.len() > before,
                    accepted,
                    "{op} after {first}"
                );
                if !accepted {
                    let answer = next_frame(&mut console, Duration::from_secs(5))
                        .await
                        .unwrap();
                    assert_eq!(
                        (&answer["id"], &answer["code"]),
                        (&json!(op), &json!("busy"))
                    );
                    // None of these says which order it is.
                    assert_eq!(answer["dispatch"], "outcome_unknown");
                }
            }
        }
    }

    #[test]
    fn only_a_console_that_accepts_it_gets_the_placement_confirmation() {
        let boot = Uuid::from_u128(1);
        let hello = HostedHello {
            placement_boot_id: Some(boot),
            capabilities: vec![
                hosted::AUTHORITY_CAPABILITY,
                PLACEMENT_CAPABILITY,
                PLACEMENT_CONFIRMATION_CAPABILITY,
            ],
            ..Default::default()
        };
        let session = |accepted: &[&str]| {
            let ack = serde_json::from_value(json!({
                "type":"hello_ack","version":"v1","session_epoch":1,"capabilities":accepted,
                "create_credit":1,"usage_event_credit":32,
            }))
            .unwrap();
            HostedSession::negotiated(&hello, ack, "test-session".into())
        };
        let answer = json!({"boot_id": boot, "waits_for_confirmation": true});
        let both = [PLACEMENT_CAPABILITY, PLACEMENT_CONFIRMATION_CAPABILITY];
        for (accepted, answer, expected) in [
            (&[][..], Some(answer.clone()), json!({})),
            (
                &both[..1],
                Some(answer.clone()),
                json!({"placement_boot_id": boot}),
            ),
            (
                &both,
                Some(answer.clone()),
                json!({"placement_boot_id": boot, "placement_confirmation": answer}),
            ),
            (&both, None, json!({"placement_boot_id": boot})),
            (
                &both,
                Some(json!({"boot_id": Uuid::from_u128(2), "waits_for_confirmation": true})),
                json!({"placement_boot_id": boot}),
            ),
        ] {
            let mut snapshot = json!({});
            session(accepted)
                .unwrap()
                .add_placement(&mut snapshot, answer);
            assert_eq!(snapshot, expected);
        }
        assert!(session(&both[1..]).is_err());
    }

    #[tokio::test]
    async fn every_report_the_session_builds_fits_the_written_contract() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        const PILOT: &str = "https://schemas.paperplanes.sh/pilot/v1.json";
        const EXTENSIONS: &str =
            "https://schemas.paperplanes.sh/pilot/v1/hosted-placement-power.schema.json";
        let mut pilot_schema: Value = serde_json::from_str(include_str!(
            "../../../contracts/pilot-protocol/v1/schema.json"
        ))
        .unwrap();
        pilot_schema.as_object_mut().unwrap().remove("oneOf");
        pilot_schema["$defs"]
            .as_object_mut()
            .unwrap()
            .remove("LegacyRequest");
        let read = |text| serde_json::from_str::<Value>(text).unwrap();
        let registry = jsonschema::Registry::new()
            .draft(jsonschema::Draft::Draft202012)
            .add(PILOT, pilot_schema)
            .unwrap()
            .add(
                EXTENSIONS,
                read(include_str!(
                    "../../../contracts/pilot-protocol/v1/placement-power/schema.json"
                )),
            )
            .unwrap()
            .add(
                "https://schemas.paperplanes.sh/runtime/hosted-placement-v1.json",
                read(include_str!(
                    "../../../contracts/pilot-protocol/v1/placement-power/runtime-placement.schema.json"
                )),
            )
            .unwrap()
            .add(
                "https://schemas.paperplanes.sh/runtime/hosted-v1.json",
                read(include_str!(
                    "../../../contracts/vendor/runtime-hosted-v1.schema.json"
                )),
            )
            .unwrap()
            .prepare()
            .unwrap();

        // The shared example of a report with sleep counts and a confirmation.
        let example = read(include_str!(
            "../../../contracts/pilot-protocol/v1/placement-power/fixtures/power.json"
        ))["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["value"].get("placement_confirmation").is_some())
            .unwrap()["value"]
            .clone();
        let boot: Uuid = serde_json::from_value(example["placement_boot_id"].clone()).unwrap();

        struct Reporter(Value);

        #[async_trait]
        impl Handler for Reporter {
            async fn handle(
                &self,
                _: Received,
                _: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _: Received) -> Response {
                panic!("unexpected request")
            }

            fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            fn hosted_signer_set(&self) -> Option<String> {
                Some("signed.signer.set".into())
            }

            fn hosted_placement_confirmation(&self) -> Option<Value> {
                Some(self.0["placement_confirmation"].clone())
            }

            async fn hosted_report(
                &self,
                epoch: u64,
                sequence: u64,
                _: Option<HealthReport>,
                _: bool,
                power: bool,
            ) -> Result<Value, HandlerError> {
                let mut report = self.0.clone();
                let fields = report.as_object_mut().unwrap();
                fields.remove("placement_boot_id");
                fields.remove("placement_confirmation");
                if !power {
                    fields.remove("power");
                }
                report["session_epoch"] = json!(epoch);
                report["sequence"] = json!(sequence);
                Ok(report)
            }
        }

        // The runtime counts a sandbox in S3, also when this connection didn't agree on that.
        let mut counted = example.clone();
        counted["power"]["asleep"] = json!(1);
        counted["power"]["in_storage"] = json!(1);
        let handler = Reporter(counted.clone());
        for (placement, power, storage, schema) in [
            (
                false,
                false,
                false,
                format!("{PILOT}#/$defs/InventorySnapshot"),
            ),
            (
                true,
                false,
                false,
                format!("{EXTENSIONS}#/$defs/PlacementInventory"),
            ),
            (
                false,
                true,
                false,
                format!("{EXTENSIONS}#/$defs/PowerInventory"),
            ),
            (
                true,
                true,
                false,
                format!("{EXTENSIONS}#/$defs/PlacementPowerInventory"),
            ),
            (
                true,
                true,
                true,
                format!("{EXTENSIONS}#/$defs/PlacementPowerInventory"),
            ),
        ] {
            let mut accepted = vec![
                hosted::AUTHORITY_CAPABILITY,
                "hosted.inventory.v1",
                CAPACITY_CAPABILITY,
                SIGNER_REPORT_CAPABILITY,
            ];
            if placement {
                accepted.extend([PLACEMENT_CAPABILITY, PLACEMENT_CONFIRMATION_CAPABILITY]);
            }
            if power {
                accepted.push(POWER_CAPABILITY);
            }
            if storage {
                accepted.push(SLEEP_STORAGE_CAPABILITY);
            }
            let hello = HostedHello {
                host_id: "host-1",
                placement_boot_id: Some(boot),
                capabilities: accepted.clone(),
                ..Default::default()
            };
            let ack = serde_json::from_value(json!({
                "type":"hello_ack","version":"v1","session_epoch":example["session_epoch"],
                "capabilities":accepted,"create_credit":1,"usage_event_credit":32,
            }))
            .unwrap();
            let hosted = HostedSession::negotiated(&hello, ack, "nonce".into()).unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pilot, (console, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            )
            .unwrap();
            let mut pilot =
                WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                    .await;
            let mut console = WebSocketStream::from_raw_socket(console, Role::Server, None).await;
            let (_shutdown, mut shutdown) = watch::channel(false);
            let (_disconnect, disconnected) = watch::channel(());
            let cancellation = Cancellation {
                disconnected,
                shutdown: shutdown.clone(),
            };
            let mut pending = PendingRequests::default();
            let mut ingress = Ingress::default();
            let mut heartbeat = FleetHeartbeat::default();
            let (status, _) = watch::channel(LinkStatus::default());
            let (_renew, mut requests) = mpsc::channel(1);
            let mut forced = None;
            let (_, mut report) = timeout(Duration::from_secs(30), async {
                tokio::join!(
                    session(
                        &mut pilot,
                        &handler,
                        &mut pending,
                        &mut shutdown,
                        &cancellation,
                        &mut ingress,
                        &mut heartbeat,
                        &status,
                        Some(hosted),
                        false,
                        None,
                        SessionRenewal {
                            session: None,
                            requests: &mut requests,
                            forced: &mut forced
                        },
                    ),
                    async {
                        loop {
                            let text = console.next().await.unwrap().unwrap().into_text().unwrap();
                            let frame: Value = serde_json::from_str(&text).unwrap();
                            if frame["type"] == "host.inventory.report" {
                                console.close(None).await.unwrap();
                                break frame;
                            }
                        }
                    },
                )
            })
            .await
            .unwrap();

            let validator = jsonschema::draft202012::options()
                .offline()
                .with_registry(&registry)
                .should_validate_formats(true)
                .build(&json!({"$ref": schema}))
                .unwrap();
            let errors: Vec<_> = validator
                .iter_errors(&report)
                .map(|error| error.to_string())
                .collect();
            assert!(errors.is_empty(), "{schema}: {errors:?}");
            assert_eq!(report.get("placement_confirmation").is_some(), placement);
            assert_eq!(report.get("power").is_some(), power);
            let fields = report.as_object_mut().unwrap();
            assert!(fields.remove("active_signer_set").is_some());
            if placement && power {
                let mut expected = counted.clone();
                if !storage {
                    expected["power"]
                        .as_object_mut()
                        .unwrap()
                        .remove("in_storage");
                }
                assert_eq!(report, expected);
            }
        }
    }

    #[test]
    fn type_sleep_is_negotiated_only_when_both_peers_support_it() {
        let core = [
            hosted::AUTHORITY_CAPABILITY,
            "hosted.inventory.v1",
            "hosted.revocation.v1",
        ];
        for (pilot_supports, console_supports) in [(true, false), (false, true), (true, true)] {
            let mut offered = core.to_vec();
            offered.push(TYPES_CAPABILITY);
            if pilot_supports {
                offered.push(TYPE_SLEEP_CAPABILITY);
            }
            let mut known = core.to_vec();
            if console_supports {
                known.extend([TYPES_CAPABILITY, TYPE_SLEEP_CAPABILITY]);
            }
            let accepted: Vec<_> = known
                .into_iter()
                .filter(|cap| offered.contains(cap))
                .collect();
            let hello = HostedHello {
                capabilities: offered,
                ..Default::default()
            };
            let ack = serde_json::from_value(json!({
                "type":"hello_ack","version":"v1","session_epoch":1,"capabilities":accepted,
                "create_credit":1,"usage_event_credit":32,
            }))
            .unwrap();
            let session = HostedSession::negotiated(&hello, ack, "test-session".into()).unwrap();
            assert!(session.supports(HostedOp::List));
            assert_eq!(session.supports(HostedOp::TypeList), console_supports);
            assert_eq!(
                session.has_capability(TYPE_SLEEP_CAPABILITY),
                pilot_supports && console_supports
            );
        }
    }

    #[tokio::test]
    async fn a_report_that_discovers_runtime_features_reconnects_to_offer_them() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct RecoveringRuntime(AtomicBool);

        #[async_trait]
        impl Handler for RecoveringRuntime {
            async fn handle(
                &self,
                _: Received,
                _: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _: Received) -> Response {
                panic!("unexpected busy response")
            }

            fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            fn hosted_hello(&self) -> Option<HostedHello<'_>> {
                const CAPS: &[&str] = &[
                    hosted::AUTHORITY_CAPABILITY,
                    "hosted.inventory.v1",
                    TYPES_CAPABILITY,
                    PLACEMENT_CAPABILITY,
                    POWER_CAPABILITY,
                    TYPE_SLEEP_CAPABILITY,
                ];
                Some(HostedHello {
                    host_id: "host",
                    runtime_revision: "revision",
                    revocation_sequence: 0,
                    placement_boot_id: None,
                    capabilities: if self.0.load(Ordering::Acquire) {
                        CAPS.to_vec()
                    } else {
                        CAPS[..2].to_vec()
                    },
                })
            }

            async fn hosted_report(
                &self,
                _: u64,
                _: u64,
                _: Option<HealthReport>,
                _: bool,
                _: bool,
            ) -> Result<Value, HandlerError> {
                self.0.store(true, Ordering::Release);
                Ok(json!({"type":"host.inventory.report"}))
            }
        }

        let handler = RecoveringRuntime(AtomicBool::new(false));
        let hello = handler.hosted_hello().unwrap();
        let ack = serde_json::from_value(json!({
            "type": "hello_ack", "version": "v1", "session_epoch": 1,
            "capabilities": ["hosted.inventory.v1"], "create_credit": 1, "usage_event_credit": 32,
        }))
        .unwrap();
        let hosted = HostedSession::negotiated(&hello, ack, "nonce".into()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (pilot, (_console, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .unwrap();
        let mut pilot =
            WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                .await;
        let (_shutdown, mut shutdown) = watch::channel(false);
        let (_disconnect, disconnected) = watch::channel(());
        let cancellation = Cancellation {
            disconnected,
            shutdown: shutdown.clone(),
        };
        let (_renew, mut requests) = mpsc::channel(1);

        let result = timeout(
            Duration::from_secs(3),
            session(
                &mut pilot,
                &handler,
                &mut PendingRequests::default(),
                &mut shutdown,
                &cancellation,
                &mut Ingress::default(),
                &mut FleetHeartbeat::default(),
                &watch::channel(LinkStatus::default()).0,
                Some(hosted),
                false,
                None,
                SessionRenewal {
                    session: None,
                    requests: &mut requests,
                    forced: &mut None,
                },
            ),
        )
        .await
        .unwrap();
        assert!(matches!(
            result,
            Err(ConnectionError::HostedCapabilitiesChanged)
        ));
        assert!(handler.hosted_hello().unwrap().capabilities.ends_with(&[
            TYPES_CAPABILITY,
            PLACEMENT_CAPABILITY,
            POWER_CAPABILITY,
            TYPE_SLEEP_CAPABILITY,
        ]));
    }

    /// A server on which a start, a copy, a release and a delete take longer than the
    /// connection.
    #[derive(Default)]
    struct SlowServer {
        started: std::sync::atomic::AtomicUsize,
        finish: tokio::sync::Notify,
        ended: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Handler for SlowServer {
        async fn handle(&self, _: Received, _: &Cancellation) -> Result<Response, HandlerError> {
            panic!("unexpected request")
        }

        fn busy(&self, _: Received) -> Response {
            panic!("unexpected busy response")
        }

        fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
            Ok(())
        }

        fn hosted_hello(&self) -> Option<HostedHello<'_>> {
            Some(HostedHello {
                host_id: "host",
                runtime_revision: "revision",
                placement_boot_id: Some(Uuid::from_u128(1)),
                capabilities: vec![
                    hosted::AUTHORITY_CAPABILITY,
                    "hosted.inventory.v1",
                    "hosted.lifecycle.v1",
                    "hosted.customer_delete.v1",
                    "hosted.revocation.v1",
                    PLACEMENT_CAPABILITY,
                    BACKUP_CAPABILITY,
                ],
                ..HostedHello::default()
            })
        }

        fn begin_hosted_session(&self, _: u64) -> bool {
            true
        }

        fn hosted_authority_proof(
            &self,
            _: &HostAuthorityChallenge,
            _: u64,
            _: &str,
        ) -> Option<Value> {
            Some(json!({"type":"host.authority.proof"}))
        }

        fn hosted_revocations_verified(&self, _: u64, _: &str, _: u64, _: &str) -> bool {
            true
        }

        async fn hosted_report(
            &self,
            _: u64,
            _: u64,
            _: Option<HealthReport>,
            _: bool,
            _: bool,
        ) -> Result<Value, HandlerError> {
            Ok(json!({"type":"host.inventory.report"}))
        }

        async fn handle_hosted(
            &self,
            request: HostedRequest,
            _: u64,
            _: StdInstant,
            cancellation: &Cancellation,
        ) -> Value {
            if request.id.starts_with("slow") {
                self.started
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.finish.notified().await;
                // The last ones end while their connection is still there.
                assert_eq!(
                    cancellation.is_cancelled(),
                    !request.id.starts_with("slow-last")
                );
                self.ended.lock().unwrap().push(request.id.clone());
            }
            request.response(Ok(json!({})))
        }
    }

    /// The server goes on with what it was told before the connection broke, and comes back
    /// at once. Before, one place could keep the whole server away for half an hour.
    #[tokio::test]
    async fn a_lost_connection_comes_back_while_an_order_still_runs() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use rcgen::{CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use tokio::net::TcpListener;
        use tokio_rustls::{TlsAcceptor, server::TlsStream};
        use tokio_tungstenite::{
            accept_hdr_async,
            tungstenite::handshake::server::{Request, Response as Accepted},
        };
        type Console = WebSocketStream<TlsStream<TcpStream>>;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let link = Link {
            url: format!("wss://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap(),
            tls: Arc::new(client),
            renewal: None,
            identity: Identity {
                account_id: "account".into(),
                pilot_id: "pilot".into(),
            },
            capabilities: Vec::new(),
            allowed_profiles: Vec::new(),
            pilot_version: "test",
        };

        async fn say(console: &mut Console, frame: Value) {
            console
                .send(Message::Text(frame.to_string().into()))
                .await
                .unwrap();
        }
        async fn hear(console: &mut Console, kind: &str) -> Value {
            loop {
                let frame = console.next().await.unwrap().unwrap().into_text().unwrap();
                let frame: Value = serde_json::from_str(&frame).unwrap();
                if frame["type"] == kind {
                    return frame;
                }
                assert!(
                    frame["type"] == "heartbeat" || frame["type"] == "host.inventory.report",
                    "{frame}"
                );
            }
        }
        // Accepts the server and lets it take orders, as the Console does.
        let connect = async |epoch: u64| {
            timeout(Duration::from_secs(8), async {
                let (stream, _) = listener.accept().await.unwrap();
                let stream = acceptor.accept(stream).await.unwrap();
                #[allow(clippy::result_large_err)]
                let choose = |_: &Request, mut response: Accepted| {
                    let chosen = hosted::SUBPROTOCOL.parse().unwrap();
                    response
                        .headers_mut()
                        .insert(SEC_WEBSOCKET_PROTOCOL, chosen);
                    Ok(response)
                };
                let mut console = accept_hdr_async(stream, choose).await.unwrap();
                let hello = hear(&mut console, "hello").await;
                let ack = json!({
                    "type":"hello_ack","version":"v1","session_epoch":epoch,
                    "capabilities":hello["capabilities"],"create_credit":1,"usage_event_credit":32,
                });
                say(&mut console, ack).await;
                hear(&mut console, "host.inventory.report").await;
                let challenge = json!({
                    "type":"host.authority.challenge","request_id":"proof",
                    "path":"/authorize/watermark","body":"{}",
                });
                say(&mut console, challenge).await;
                hear(&mut console, "host.authority.proof").await;
                let ack = json!({
                    "type":"host.reconcile.ack","host_id":"host","session_epoch":epoch,
                    "inventory_sequence":1,"revocation_sequence":0,"revocation_watermark":"proof",
                    "placement_boot_id":Uuid::from_u128(1),"placement_orders":[],
                });
                say(&mut console, ack).await;
                console
            })
            .await
            .expect("the server connects although an order still runs")
        };
        // `name` says which order it is, also when it comes again under another ID.
        let order = async |console: &mut Console, epoch: u64, op: &str, id: &str, name: &str| {
            let claims = json!({"target":{"sandbox_id":name,"generation":2}}).to_string();
            let attempt = json!({"attempt_key":name});
            let params = match op {
                "place" => {
                    json!({"signed_order":format!("a.{}.b", URL_SAFE_NO_PAD.encode(claims))})
                }
                "create" => json!({"attempt":attempt}),
                "snapshot_restore" => json!({"create":{"attempt":attempt}}),
                "patch" => json!({"mutation_id":name}),
                "delete" => json!({"request":{"operation_id":name}}),
                _ => json!({}),
            };
            let request = json!({
                "type":"hosted.request","session_epoch":epoch,"id":id,
                "op":format!("runtime.hosted.{op}"),"params":params,
            });
            say(console, request).await;
        };
        let answer = async |console: &mut Console, id: &str, status: &str, dispatch: Value| {
            let response = timeout(Duration::from_secs(5), hear(console, "hosted.response"))
                .await
                .unwrap();
            assert_eq!(response["id"], id);
            assert_eq!(response["status"], status, "{response}");
            assert_eq!(response["dispatch"], dispatch, "{response}");
            if status == "error" {
                assert_eq!(response["code"], "busy");
            }
        };

        let handler = SlowServer::default();
        let (stop, shutdown) = watch::channel(false);
        let console = async {
            let mut console = connect(1).await;
            let count = async |slow: &dyn Fn() -> usize, expected: usize| {
                timeout(Duration::from_secs(5), async {
                    while slow() < expected {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            };
            let started = || handler.started.load(std::sync::atomic::Ordering::SeqCst);
            let ended = || handler.ended.lock().unwrap().len();
            for (op, id) in [
                ("place", "slow-place"),
                ("supersede", "slow-release"),
                ("delete", "slow-delete"),
            ] {
                order(&mut console, 1, op, id, "one").await;
            }
            count(&started, 3).await;
            drop(console);

            let mut console = connect(2).await;
            assert_eq!(ended(), 0);
            // Access can be taken away meanwhile, and other orders go on.
            for op in ["revoke_access", "create_status", "place", "confirm"] {
                order(&mut console, 2, op, op, "two").await;
                answer(&mut console, op, "ok", Value::Null).await;
            }
            // The same orders again are not passed on, and nobody takes them for refused.
            for op in ["place", "delete"] {
                order(&mut console, 2, op, op, "one").await;
                answer(&mut console, op, "error", json!("outcome_unknown")).await;
            }
            // Creates and changes still run one at a time. These never came before, so the
            // Console may send them again.
            for (op, name) in [("delete", "two"), ("create", "one"), ("patch", "one")] {
                order(&mut console, 2, op, op, name).await;
                answer(&mut console, op, "error", json!("not_dispatched")).await;
            }
            order(&mut console, 2, "snapshot_restore", "slow-copy", "one").await;
            count(&started, 4).await;
            drop(console);

            // They outlive another connection, and then end on the next one.
            let mut console = connect(3).await;
            assert_eq!(ended(), 0);
            order(&mut console, 3, "snapshot_restore", "copy", "one").await;
            answer(&mut console, "copy", "error", json!("outcome_unknown")).await;
            order(&mut console, 3, "snapshot_restore", "copy", "two").await;
            answer(&mut console, "copy", "ok", Value::Null).await;
            handler.finish.notify_waiters();
            count(&ended, 4).await;
            // Their answers belong to the first connections. Nobody gets them on this one, and
            // the same order is passed on again.
            order(&mut console, 3, "delete", "delete", "one").await;
            answer(&mut console, "delete", "ok", Value::Null).await;
            // If it has to wait for another one, its outcome is still unknown.
            order(&mut console, 3, "delete", "slow-last", "three").await;
            count(&started, 5).await;
            // So is that of the one that runs, although it came on this connection.
            for (name, dispatch) in [
                ("one", "outcome_unknown"),
                ("three", "outcome_unknown"),
                ("two", "not_dispatched"),
            ] {
                order(&mut console, 3, "delete", "delete", name).await;
                answer(&mut console, "delete", "error", json!(dispatch)).await;
            }
            handler.finish.notify_waiters();
            answer(&mut console, "slow-last", "ok", Value::Null).await;
            // The release from the first connection can't be recognised, and a read changes
            // nothing.
            order(&mut console, 3, "supersede", "slow-last-release", "four").await;
            count(&started, 6).await;
            order(&mut console, 3, "get", "slow-last-read", "four").await;
            count(&started, 7).await;
            for (op, dispatch) in [
                ("supersede", "outcome_unknown"),
                ("confirm", "outcome_unknown"),
                ("get", "not_dispatched"),
            ] {
                order(&mut console, 3, op, op, "one").await;
                answer(&mut console, op, "error", json!(dispatch)).await;
            }
            handler.finish.notify_waiters();
            for _ in 0..2 {
                hear(&mut console, "hosted.response").await;
            }
            stop.send(true).unwrap();
        };
        let (result, ()) = tokio::join!(link.run(&handler, shutdown), console);
        result.unwrap();
    }

    #[test]
    fn only_a_new_offer_or_another_boot_needs_a_new_connection() {
        let boot = Uuid::new_v4();
        let hello = |placement_boot_id, offers: &[&'static str]| HostedHello {
            host_id: "host",
            runtime_revision: "revision",
            revocation_sequence: 0,
            placement_boot_id,
            capabilities: [&[hosted::AUTHORITY_CAPABILITY], offers].concat(),
        };
        let all = [
            TYPES_CAPABILITY,
            PLACEMENT_CAPABILITY,
            POWER_CAPABILITY,
            TYPE_SLEEP_CAPABILITY,
        ];
        let ack = serde_json::from_value(json!({
            "type": "hello_ack", "version": "v1", "session_epoch": 1,
            "capabilities": all, "create_credit": 1, "usage_event_credit": 32,
        }))
        .unwrap();
        let session =
            HostedSession::negotiated(&hello(Some(boot), &all), ack, "nonce".into()).unwrap();
        for (boot_id, offers, expected) in [
            (Some(boot), all.to_vec(), false),
            // The last sleeping sandbox woke, or the runtime did not answer for a while.
            (Some(boot), all[..2].to_vec(), false),
            (Some(boot), vec![], false),
            (Some(boot), [&all[..], &["hosted.next.v1"]].concat(), true),
            (Some(Uuid::new_v4()), all.to_vec(), true),
            (None, all.to_vec(), true),
        ] {
            assert_eq!(
                session.needs_new_hello(&hello(boot_id, &offers)),
                expected,
                "{offers:?}"
            );
        }
    }

    /// A server that checks its sandbox image. It measures for one caller at a time.
    #[derive(Default)]
    struct CheckingServer {
        checking: std::sync::atomic::AtomicBool,
        lane: tokio::sync::Mutex<()>,
        /// Answers the question whether the check has ended.
        ended: tokio::sync::Notify,
        /// While this is held, a report has measured the server but is not finished.
        reports: tokio::sync::Mutex<()>,
        measured: tokio::sync::Notify,
        refuse: tokio::sync::Notify,
    }

    impl CheckingServer {
        fn set(&self, checking: bool) {
            self.checking
                .store(checking, std::sync::atomic::Ordering::SeqCst);
        }

        /// A create that the runtime refuses when the test says so.
        async fn refused_create(&self) -> Value {
            self.refuse.notified().await;
            json!({"type": "hosted.response", "op": "runtime.hosted.create", "status": "error"})
        }
    }

    #[async_trait]
    impl Handler for CheckingServer {
        async fn handle(&self, _: Received, _: &Cancellation) -> Result<Response, HandlerError> {
            panic!("unexpected request")
        }

        fn busy(&self, _: Received) -> Response {
            panic!("unexpected busy response")
        }

        fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
            Ok(())
        }

        fn hosted_image_check(&self) -> Option<&'static str> {
            self.checking
                .load(std::sync::atomic::Ordering::SeqCst)
                .then_some("checking")
        }

        async fn hosted_image_check_ended(&self) {
            let _lane = self.lane.lock().await;
            self.ended.notified().await;
        }

        async fn hosted_report(
            &self,
            _: u64,
            sequence: u64,
            _: Option<HealthReport>,
            _: bool,
            _: bool,
        ) -> Result<Value, HandlerError> {
            let _lane = self.lane.lock().await;
            self.measured.notify_one();
            let _finished = self.reports.lock().await;
            Ok(json!({"type": "host.inventory.report", "sequence": sequence}))
        }
    }

    type TestConsole = WebSocketStream<TcpStream>;

    /// The next frame, except heartbeats, within the given time.
    async fn next_frame(console: &mut TestConsole, within: Duration) -> Option<Value> {
        timeout(within, async {
            loop {
                let message = console.next().await.unwrap().unwrap().into_text().unwrap();
                let frame: Value = serde_json::from_str(&message).unwrap();
                if frame["type"] != "heartbeat" {
                    break frame;
                }
            }
        })
        .await
        .ok()
    }

    async fn with_checking_server(
        server: &CheckingServer,
        says_image_check: bool,
        check: impl AsyncFnOnce(&mut TestConsole),
    ) {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        let capabilities = vec![
            hosted::AUTHORITY_CAPABILITY,
            "hosted.inventory.v1",
            CAPACITY_CAPABILITY,
            IMAGE_CHECK_CAPABILITY,
        ];
        let accepted = &capabilities[1..if says_image_check { 4 } else { 3 }];
        let ack = serde_json::from_value(json!({
            "type": "hello_ack", "version": "v1", "session_epoch": 1,
            "capabilities": accepted, "create_credit": 1, "usage_event_credit": 32,
        }))
        .unwrap();
        let hello = HostedHello {
            host_id: "host",
            runtime_revision: "revision",
            capabilities: capabilities.clone(),
            ..HostedHello::default()
        };
        let hosted = HostedSession::negotiated(&hello, ack, "nonce".into()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (pilot, (console, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .unwrap();
        let pilot = MaybeTlsStream::Plain(pilot);
        let mut pilot = WebSocketStream::from_raw_socket(pilot, Role::Client, None).await;
        let mut console = WebSocketStream::from_raw_socket(console, Role::Server, None).await;
        let (_shutdown, mut shutdown) = watch::channel(false);
        let (_disconnect, disconnected) = watch::channel(());
        let cancellation = Cancellation {
            disconnected,
            shutdown: shutdown.clone(),
        };
        let mut pending = PendingRequests::default();
        pending
            .hosted
            .push(HostedOp::Create, None, Box::pin(server.refused_create()));
        let (_renew, mut requests) = mpsc::channel(1);
        let (mut ingress, mut heartbeat) = (Ingress::default(), FleetHeartbeat::default());
        let status = watch::channel(LinkStatus::default()).0;
        let mut forced = None;
        let session = session(
            &mut pilot,
            server,
            &mut pending,
            &mut shutdown,
            &cancellation,
            &mut ingress,
            &mut heartbeat,
            &status,
            Some(hosted),
            false,
            None,
            SessionRenewal {
                session: None,
                requests: &mut requests,
                forced: &mut forced,
            },
        );
        tokio::select! {
            result = session => panic!("the session ended: {:?}", result.err()),
            () = check(&mut console) => {}
        }
    }

    const BEFORE_A_HEARTBEAT: Duration = Duration::from_secs(HEARTBEAT_INTERVAL.as_secs() / 2);

    #[tokio::test]
    async fn the_end_of_the_image_check_is_reported_without_waiting_for_a_heartbeat() {
        for supported in [true, false] {
            let server = CheckingServer::default();
            server.set(true);
            with_checking_server(&server, supported, async |console| {
                let first = next_frame(console, BEFORE_A_HEARTBEAT).await.unwrap();
                assert_eq!(first["sequence"], 1);
                let state = supported.then(|| json!("checking"));
                assert_eq!(first.get("image_check"), state.as_ref());
                server.set(false);
                server.ended.notify_one();
                let next = next_frame(console, BEFORE_A_HEARTBEAT).await;
                assert_eq!(next.is_some(), supported, "{next:?}");
                if let Some(next) = next {
                    assert_eq!(next["sequence"], 2);
                    assert_eq!(next.get("image_check"), None);
                }
            })
            .await;
        }
    }

    #[tokio::test]
    async fn a_heartbeat_reports_while_the_image_check_waits_for_its_answer() {
        let server = CheckingServer::default();
        server.set(true);
        with_checking_server(&server, true, async |console| {
            let first = next_frame(console, BEFORE_A_HEARTBEAT).await.unwrap();
            assert_eq!(first["sequence"], 1);
            // The runtime does not answer whether the check has ended.
            let next = next_frame(console, HEARTBEAT_INTERVAL + BEFORE_A_HEARTBEAT).await;
            let next = next.expect("a report after the heartbeat");
            assert_eq!(next["sequence"], 2);
            assert_eq!(next["image_check"], "checking");
            // The session asks again after that report.
            server.set(false);
            server.ended.notify_one();
            let last = next_frame(console, BEFORE_A_HEARTBEAT).await.unwrap();
            assert_eq!(last["sequence"], 3);
            assert_eq!(last.get("image_check"), None);
        })
        .await;
    }

    #[tokio::test]
    async fn a_refused_create_is_followed_by_a_report_that_measured_after_it() {
        for (supported, during_a_report) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let case = format!("supported {supported}, during a report {during_a_report}");
            let server = CheckingServer::default();
            let refuse = async |console: &mut TestConsole| {
                server.refuse.notify_one();
                let refusal = next_frame(console, BEFORE_A_HEARTBEAT).await.unwrap();
                assert_eq!(refusal["status"], "error", "{case}");
            };
            let unfinished = server.reports.lock().await;
            with_checking_server(&server, supported, async |console| {
                server.measured.notified().await;
                if during_a_report {
                    refuse(console).await;
                }
                drop(unfinished);
                let first = next_frame(console, BEFORE_A_HEARTBEAT).await.unwrap();
                assert_eq!(first["sequence"], 1, "{case}");
                if !during_a_report {
                    refuse(console).await;
                }
                let next = next_frame(console, BEFORE_A_HEARTBEAT).await;
                assert_eq!(next.is_some(), supported, "{case}: {next:?}");
                if let Some(next) = next {
                    assert_eq!(next["sequence"], 2, "{case}");
                }
                // One refusal is followed by one report.
                let more = next_frame(console, Duration::from_secs(1)).await;
                assert_eq!(more, None, "{case}");
            })
            .await;
        }
    }

    #[tokio::test]
    async fn rolled_back_console_gets_legacy_inventory_and_heartbeats() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct InventoryHandler;
        #[async_trait]
        impl Handler for InventoryHandler {
            async fn handle(
                &self,
                _: Received,
                _: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _: Received) -> Response {
                panic!("unexpected busy response")
            }

            fn ingress(&self, _: IngressCounts, _: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            async fn hosted_report(
                &self,
                epoch: u64,
                sequence: u64,
                _: Option<HealthReport>,
                capacity: bool,
                power: bool,
            ) -> Result<Value, HandlerError> {
                let mut report = json!({
                    "type": "host.inventory.report", "session_epoch": epoch, "sequence": sequence,
                    "headroom": { "slots": 3, "cpu_millis": 0, "memory_bytes": 0, "disk_bytes": 0 }
                });
                if capacity {
                    report["capacity"] = json!({"slots": 7});
                    report["headroom"]["slots"] = json!(5);
                }
                if power {
                    report["power"] = json!({"active": 2, "asleep": 1, "wake_reserve": 1});
                }
                Ok(report)
            }
        }

        let hello = HostedHello {
            host_id: "host",
            runtime_revision: "revision",
            revocation_sequence: 0,
            placement_boot_id: None,
            capabilities: vec![
                hosted::AUTHORITY_CAPABILITY,
                "hosted.inventory.v1",
                CAPACITY_CAPABILITY,
                POWER_CAPABILITY,
                TYPES_CAPABILITY,
                TYPE_SLEEP_CAPABILITY,
            ],
        };
        let handler = InventoryHandler;
        for epoch in [1_u64, 2] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let (pilot, (console, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            )
            .unwrap();
            let mut pilot =
                WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                    .await;
            let mut console = WebSocketStream::from_raw_socket(console, Role::Server, None).await;
            let mut capabilities = vec!["hosted.inventory.v1"];
            if epoch == 1 {
                capabilities.extend([CAPACITY_CAPABILITY, POWER_CAPABILITY]);
            }
            console.send(Message::Text(json!({
                "type": "hello_ack", "version": "v1", "session_epoch": epoch, "capabilities": capabilities,
                "create_credit": 1, "usage_event_credit": 32,
            }).to_string().into())).await.unwrap();
            let ack = pilot.next().await.unwrap().unwrap().into_text().unwrap();
            let hosted = HostedSession::negotiated(
                &hello,
                serde_json::from_str(&ack).unwrap(),
                "nonce".into(),
            )
            .unwrap();

            let (_shutdown, mut shutdown) = watch::channel(false);
            let (_disconnect, disconnected) = watch::channel(());
            let cancellation = Cancellation {
                disconnected,
                shutdown: shutdown.clone(),
            };
            let mut pending = PendingRequests::default();
            let mut ingress = Ingress::default();
            let (status, _) = watch::channel(LinkStatus::default());
            let mut heartbeat = FleetHeartbeat::default();
            let (_renew, mut requests) = mpsc::channel(1);
            let mut forced = None;
            heartbeat.request(Uuid::from_u128(epoch.into()), Instant::now());
            let expected_heartbeats = if epoch == 1 { 1 } else { 2 };
            let (result, ()) = timeout(Duration::from_secs(30), async {
                tokio::join!(
                    session(
                        &mut pilot,
                        &handler,
                        &mut pending,
                        &mut shutdown,
                        &cancellation,
                        &mut ingress,
                        &mut heartbeat,
                        &status,
                        Some(hosted),
                        false,
                        None,
                        SessionRenewal {
                            session: None,
                            requests: &mut requests,
                            forced: &mut forced
                        }
                    ),
                    async {
                        let mut heartbeats = 0;
                        let mut snapshots = 0;
                        while heartbeats < expected_heartbeats || snapshots < 2 {
                            let message =
                                console.next().await.unwrap().unwrap().into_text().unwrap();
                            let frame: Value = serde_json::from_str(&message).unwrap();
                            match frame["type"].as_str().unwrap() {
                                "heartbeat" => {
                                    assert_eq!(frame["seq"], json!(heartbeats));
                                    console
                                        .send(Message::Text(
                                            json!({"type": "heartbeat_ack", "seq": heartbeats})
                                                .to_string()
                                                .into(),
                                        ))
                                        .await
                                        .unwrap();
                                    heartbeats += 1;
                                }
                                "host.inventory.report" => {
                                    assert_eq!(frame["session_epoch"], json!(epoch));
                                    assert_eq!(frame.get("capacity").is_some(), epoch == 1);
                                    assert_eq!(
                                        frame["headroom"]["slots"],
                                        json!(if epoch == 1 { 5 } else { 3 })
                                    );
                                    if epoch == 1 {
                                        assert_eq!(frame["power"], json!({"active": 2, "asleep": 1, "wake_reserve": 1}));
                                    } else {
                                        let legacy = json!({
                                            "type": "host.inventory.report", "session_epoch": epoch,
                                            "sequence": snapshots + 1,
                                            "headroom": { "slots": 3, "cpu_millis": 0, "memory_bytes": 0, "disk_bytes": 0 },
                                        });
                                        assert_eq!(message.as_str(), legacy.to_string());
                                    }
                                    snapshots += 1;
                                }
                                kind => panic!("unexpected message {kind}"),
                            }
                        }
                        console.close(None).await.unwrap();
                    },
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, Err(ConnectionError::Closed)));
        }
    }

    #[tokio::test]
    async fn fleet_heartbeat_grace_survives_replayed_requests_on_reconnect() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::protocol::Role;

        struct FleetHandler;

        #[async_trait]
        impl Handler for FleetHandler {
            async fn handle(
                &self,
                _received: Received,
                _cancellation: &Cancellation,
            ) -> Result<Response, HandlerError> {
                panic!("unexpected request")
            }

            fn busy(&self, _received: Received) -> Response {
                panic!("unexpected request")
            }

            fn ingress(&self, _counts: IngressCounts, _closed: bool) -> Result<(), HandlerError> {
                Ok(())
            }

            fn fleet_operations(&self) -> bool {
                true
            }

            fn fleet_operation(&self, _message: &str) -> bool {
                true
            }
        }

        async fn drive_session(heartbeat: &mut FleetHeartbeat, operation: Uuid) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pilot, (console, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            )
            .unwrap();
            let mut pilot =
                WebSocketStream::from_raw_socket(MaybeTlsStream::Plain(pilot), Role::Client, None)
                    .await;
            let mut console = WebSocketStream::from_raw_socket(console, Role::Server, None).await;
            let (_shutdown, mut shutdown) = watch::channel(false);
            let (_disconnect, disconnected) = watch::channel(());
            let cancellation = Cancellation {
                disconnected,
                shutdown: shutdown.clone(),
            };
            let mut pending = PendingRequests::default();
            let mut ingress = Ingress::default();
            let (_renew, mut requests) = mpsc::channel(1);
            let mut forced = None;
            let (status, _) = watch::channel(LinkStatus::default());
            let (result, ()) = timeout(Duration::from_secs(4), async {
                tokio::join!(
                    session(
                        &mut pilot,
                        &FleetHandler,
                        &mut pending,
                        &mut shutdown,
                        &cancellation,
                        &mut ingress,
                        heartbeat,
                        &status,
                        None,
                        false,
                        None,
                        SessionRenewal {
                            session: None,
                            requests: &mut requests,
                            forced: &mut forced
                        },
                    ),
                    async {
                        let frame =
                            json!({"type": "fleet.operation.request", "operation_id": operation});
                        console
                            .send(Message::Text(frame.to_string().into()))
                            .await
                            .unwrap();
                        console
                            .send(Message::Ping(Vec::new().into()))
                            .await
                            .unwrap();
                        assert!(matches!(console.next().await, Some(Ok(Message::Pong(_)))));
                        console.close(None).await.unwrap();
                    },
                )
            })
            .await
            .unwrap();
            assert!(matches!(result, Err(ConnectionError::Closed)));
        }

        let mut heartbeat = FleetHeartbeat::default();
        let operation = Uuid::from_u128(1);
        drive_session(&mut heartbeat, operation).await;
        let original = heartbeat.active_until.unwrap();
        drive_session(&mut heartbeat, operation).await;
        assert_eq!(heartbeat.active_until, Some(original));
        assert_eq!(heartbeat.interval(original.1), HEARTBEAT_INTERVAL);
        drive_session(&mut heartbeat, Uuid::from_u128(2)).await;
        assert_ne!(heartbeat.active_until.unwrap().0, operation);
    }

    #[test]
    fn reconnect_delay_has_full_jitter_within_cap() {
        for cap in [BACKOFF_MIN, Duration::from_secs(8), BACKOFF_MAX] {
            let samples: Vec<_> = (0..128).map(|_| jittered_backoff(cap)).collect();
            assert!(samples.iter().all(|delay| *delay <= cap));
            assert!(samples.iter().any(|delay| *delay < cap / 4));
            assert!(samples.iter().any(|delay| *delay > cap * 3 / 4));
        }
    }
}
