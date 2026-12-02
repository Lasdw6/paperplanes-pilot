use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt, future::BoxFuture};
use pilot_proto::{
    FromConsole, FromPilot, Identity, MAX_MESSAGE_BYTES, Op, Response, SUBPROTOCOL, VERSION,
    unix_ms,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use serde_json::value::RawValue;
use std::{
    fs::File,
    io::BufReader,
    path::Path,
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    net::TcpStream,
    sync::watch,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message, client::IntoClientRequest, http::header::SEC_WEBSOCKET_PROTOCOL,
        protocol::WebSocketConfig,
    },
};
use url::Url;
use x509_parser::{extensions::GeneralName, prelude::*};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Pending<'a> = Option<BoxFuture<'a, Result<Response, HandlerError>>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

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
}

fn certificates(path: &Path) -> std::io::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut BufReader::new(File::open(path)?)).collect()
}

fn verify_identity(leaf: &CertificateDer<'_>, identity: &Identity) -> Result<(), TlsError> {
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
    if uris.next() != Some(identity.san_uri().as_str()) || uris.next().is_some() {
        return Err(TlsError::Identity);
    }
    Ok(())
}

fn private_key(path: &Path) -> std::io::Result<Option<PrivateKeyDer<'static>>> {
    rustls_pemfile::private_key(&mut BufReader::new(File::open(path)?))
}

pub fn load_tls(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
    identity: &Identity,
) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    for root in certificates(ca_path).map_err(|_| TlsError::Ca)? {
        roots.add(root).map_err(|_| TlsError::Ca)?;
    }
    if roots.is_empty() {
        return Err(TlsError::Ca);
    }
    let certs = certificates(cert_path).map_err(|_| TlsError::Certificate)?;
    verify_identity(certs.first().ok_or(TlsError::Certificate)?, identity)?;
    let key = private_key(key_path)
        .map_err(|_| TlsError::Key)?
        .ok_or(TlsError::Key)?;
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::Configuration)?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .map_err(|_| TlsError::Configuration)?;
    Ok(Arc::new(config))
}

pub struct Received {
    pub request: Box<RawValue>,
    pub unix_ms: u64,
    pub instant: StdInstant,
}

#[derive(Debug, thiserror::Error)]
#[error("audit output is unavailable")]
pub struct HandlerError;

#[async_trait]
pub trait Handler: Sync {
    async fn handle(&self, received: Received) -> Result<Response, HandlerError>;
    fn busy(&self, received: Received) -> Result<Response, HandlerError>;
}

pub struct Link {
    pub url: Url,
    pub tls: Arc<ClientConfig>,
    pub identity: Identity,
    pub capabilities: Vec<Op>,
    pub pilot_version: &'static str,
}

#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    #[error("console connection failed")]
    Connect,
    #[error("console protocol negotiation failed")]
    Negotiation,
    #[error("console transport closed")]
    Closed,
    #[error("console message invalid")]
    Message,
    #[error("console heartbeat timed out")]
    Heartbeat,
    #[error(transparent)]
    Handler(#[from] HandlerError),
}

async fn send(socket: &mut Socket, message: FromPilot) -> Result<(), ConnectionError> {
    let payload = serde_json::to_string(&message).map_err(|_| ConnectionError::Message)?;
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(ConnectionError::Message);
    }
    timeout(WRITE_TIMEOUT, socket.send(Message::Text(payload.into())))
        .await
        .map_err(|_| ConnectionError::Closed)?
        .map_err(|_| ConnectionError::Closed)
}

async fn receive(socket: &mut Socket) -> Result<FromConsole, ConnectionError> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).map_err(|_| ConnectionError::Message);
            }
            Some(Ok(Message::Ping(_))) => {
                // Tungstenite queues a pong when it receives a ping.
                timeout(WRITE_TIMEOUT, socket.flush())
                    .await
                    .map_err(|_| ConnectionError::Closed)?
                    .map_err(|_| ConnectionError::Closed)?;
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Binary(_) | Message::Frame(_))) => {
                return Err(ConnectionError::Message);
            }
            _ => return Err(ConnectionError::Closed),
        }
    }
}

impl Link {
    async fn connect(&self) -> Result<Socket, ConnectionError> {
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
            SUBPROTOCOL.parse().expect("static header"),
        );
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_MESSAGE_BYTES));
        let (mut socket, response) = connect_async_tls_with_config(
            request,
            Some(config),
            true,
            Some(Connector::Rustls(self.tls.clone())),
        )
        .await
        .map_err(|_| ConnectionError::Connect)?;
        if response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            != Some(SUBPROTOCOL)
        {
            return Err(ConnectionError::Negotiation);
        }
        send(
            &mut socket,
            FromPilot::Hello {
                identity: self.identity.clone(),
                versions: vec![VERSION.into()],
                capabilities: self.capabilities.clone(),
                pilot_version: self.pilot_version.into(),
            },
        )
        .await?;
        match receive(&mut socket).await? {
            FromConsole::HelloAck { version } if version == VERSION => Ok(socket),
            _ => Err(ConnectionError::Negotiation),
        }
    }

    pub async fn run(
        &self,
        handler: &impl Handler,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HandlerError> {
        let mut backoff = BACKOFF_MIN;
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let connected = tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                result = timeout(CONNECT_TIMEOUT, self.connect()) => {
                    result.unwrap_or(Err(ConnectionError::Connect))
                }
            };
            let error = match connected {
                Ok(mut socket) => {
                    tracing::info!("console session established");
                    let started = Instant::now();
                    let mut pending = None;
                    let result = session(&mut socket, handler, &mut pending, &mut shutdown).await;
                    drop(socket);
                    // A transport failure or shutdown must not cancel a dispatched mutation.
                    if let Some(pending) = pending {
                        pending.await?;
                    }
                    if started.elapsed() >= HEARTBEAT_TIMEOUT {
                        backoff = BACKOFF_MIN;
                    }
                    match result {
                        Ok(()) => return Ok(()),
                        Err(ConnectionError::Handler(error)) => return Err(error),
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };
            tracing::warn!(%error, retry_seconds = backoff.as_secs(), "console reconnect scheduled");
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }
}

async fn session<'a>(
    socket: &mut Socket,
    handler: &'a impl Handler,
    pending: &mut Pending<'a>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), ConnectionError> {
    let mut tick = interval_at(Instant::now() + HEARTBEAT_INTERVAL, HEARTBEAT_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut next_seq = 0_u32;
    let mut heartbeat = None;

    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            _ = tick.tick() => {
                if let Some((_, sent)) = heartbeat {
                    if Instant::now() - sent >= HEARTBEAT_TIMEOUT {
                        return Err(ConnectionError::Heartbeat);
                    }
                } else {
                    send(socket, FromPilot::Heartbeat { seq: next_seq }).await?;
                    heartbeat = Some((next_seq, Instant::now()));
                    next_seq = next_seq.wrapping_add(1);
                }
            }
            response = async { pending.as_mut().expect("pending request").await }, if pending.is_some() => {
                *pending = None;
                send(socket, FromPilot::Response { response: response? }).await?;
            }
            message = receive(socket) => match message? {
                FromConsole::Request { request } => {
                    let received = Received { request, unix_ms: unix_ms(), instant: StdInstant::now() };
                    if pending.is_some() {
                        let response = handler.busy(received)?;
                        send(socket, FromPilot::Response { response }).await?;
                    } else {
                        *pending = Some(handler.handle(received));
                    }
                }
                FromConsole::HeartbeatAck { seq } => {
                    if heartbeat.is_some_and(|(pending, _)| pending == seq) {
                        heartbeat = None;
                    }
                }
                FromConsole::HelloAck { .. } => return Err(ConnectionError::Message),
            }
        }
    }
}
