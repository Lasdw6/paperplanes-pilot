use crate::{
    ClientPair, TlsError, ca_roots, make_tls, read_client_pair, server_roots, verified_identity,
};
use pilot_proto::{FromPilot, Identity};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use std::{
    fs::File,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, sleep_until};
use uuid::Uuid;

const MAX_BUNDLE_BYTES: usize = 64 * 1024;
const MAX_CHAIN_LENGTH: usize = 8;
const MAX_LIFETIME: u64 = 30 * 24 * 60 * 60;
const CLOCK_SKEW: u64 = 5 * 60;
pub(super) const RENEWAL_RETRY: Duration = Duration::from_secs(60);

pub struct Renewal {
    server_roots: RootCertStore,
    verifier: Arc<dyn ClientCertVerifier>,
    bundle: PathBuf,
    validity: Validity,
    enrolled_key: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) struct Validity {
    renew_at: u64,
    pub(super) expires_at: u64,
}

impl Validity {
    pub(super) async fn wait_for_expiry(self) {
        tokio::time::sleep(Duration::from_secs(
            self.expires_at.saturating_sub(UnixTime::now().as_secs()),
        ))
        .await;
    }
}

pub(super) struct Credentials {
    pub(super) tls: Arc<ClientConfig>,
    pub(super) validity: Validity,
    chain: Vec<CertificateDer<'static>>,
    key: KeyPair,
}

impl Renewal {
    pub fn load(
        server_ca: Option<&Path>,
        bootstrap_cert: &Path,
        bootstrap_key: &Path,
        client_ca: &Path,
        bundle: &Path,
        identity: &Identity,
    ) -> Result<(Arc<ClientConfig>, Self), TlsError> {
        let server_roots = server_roots(server_ca)?;
        let client_roots = ca_roots(client_ca).map_err(|_| TlsError::ClientCa)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| TlsError::ClientCa)?;

        let (chain, key) = match File::open(bundle) {
            Ok(file) => read_bundle(file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                read_client_pair(bootstrap_cert, bootstrap_key)?
            }
            Err(_) => return Err(TlsError::Storage),
        };
        let validity = verify_chain(&*verifier, &chain, identity, false)?;
        let tls = make_tls(server_roots.clone(), chain, key)?;
        Ok((
            tls,
            Self {
                server_roots,
                verifier,
                bundle: bundle.into(),
                validity,
                enrolled_key: None,
            },
        ))
    }

    /// Trust the same gateway roots as the link and renewed link credentials.
    /// The HTTPS reachability probe does not present the enrollment identity.
    pub fn server_probe_tls(&self) -> Result<ClientConfig, TlsError> {
        Ok(super::server_tls(self.server_roots.clone())?.with_no_client_auth())
    }

    /// Keep the enrolled key for assessment-only certificates. Their
    /// confirmation phrase is tied to this key across renewals.
    pub fn with_enrolled_key(mut self, path: &Path) -> Result<Self, TlsError> {
        let mut pem = String::new();
        File::open(path)
            .map_err(|_| TlsError::Key)?
            .take(MAX_BUNDLE_BYTES as u64 + 1)
            .read_to_string(&mut pem)
            .map_err(|_| TlsError::Key)?;
        if pem.len() > MAX_BUNDLE_BYTES {
            return Err(TlsError::Key);
        }
        let key = KeyPair::from_pem(&pem).map_err(|_| TlsError::Key)?;
        match File::open(&self.bundle) {
            Ok(file) => {
                let (_, promoted) = read_bundle(file)?;
                if promoted.secret_der() != key.serialize_der() {
                    return Err(TlsError::Key);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(TlsError::Storage),
        }
        self.enrolled_key = Some(pem);
        Ok(self)
    }

    pub(super) fn validity(&self) -> Validity {
        self.validity
    }

    fn stage(
        &self,
        identity: &Identity,
        current: Validity,
        key: KeyPair,
        chain_pem: &str,
    ) -> Result<Credentials, TlsError> {
        if chain_pem.len() > MAX_BUNDLE_BYTES {
            return Err(TlsError::Certificate);
        }
        let chain = rustls_pemfile::certs(&mut chain_pem.as_bytes())
            .collect::<io::Result<Vec<_>>>()
            .map_err(|_| TlsError::Certificate)?;
        let validity = verify_chain(&*self.verifier, &chain, identity, true)?;
        if validity.expires_at <= current.expires_at
            || validity.renew_at <= UnixTime::now().as_secs()
        {
            return Err(TlsError::ClientChain);
        }
        let tls = make_tls(
            self.server_roots.clone(),
            chain.clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
        Ok(Credentials {
            tls,
            validity,
            chain,
            key,
        })
    }

    pub(super) fn promote(&self, credentials: &Credentials) -> Result<(), TlsError> {
        persist(&self.bundle, &credentials.chain, &credentials.key).map_err(|_| TlsError::Storage)
    }
}

fn verify_chain(
    verifier: &dyn ClientCertVerifier,
    chain: &[CertificateDer<'_>],
    identity: &Identity,
    newly_issued: bool,
) -> Result<Validity, TlsError> {
    let (leaf, intermediates) = chain.split_first().ok_or(TlsError::Certificate)?;
    if chain.len() > MAX_CHAIN_LENGTH {
        return Err(TlsError::Certificate);
    }
    let certificate = verified_identity(leaf, identity, true)?;
    let now = UnixTime::now();
    let extended_key_usage = certificate
        .extended_key_usage()
        .map_err(|_| TlsError::Certificate)?
        .ok_or(TlsError::ClientChain)?;
    if !extended_key_usage.value.client_auth {
        return Err(TlsError::ClientChain);
    }
    let validity = certificate.validity();
    let issued_at =
        u64::try_from(validity.not_before.timestamp()).map_err(|_| TlsError::ClientChain)?;
    let expires_at =
        u64::try_from(validity.not_after.timestamp()).map_err(|_| TlsError::ClientChain)?;
    let lifetime = expires_at
        .checked_sub(issued_at)
        .ok_or(TlsError::ClientChain)?;
    if issued_at > now.as_secs() + CLOCK_SKEW
        || (newly_issued && lifetime > MAX_LIFETIME + CLOCK_SKEW)
    {
        return Err(TlsError::ClientChain);
    }
    // Apply the same clock tolerance when loading a previously promoted pair.
    let verification_time = now.max(UnixTime::since_unix_epoch(Duration::from_secs(issued_at)));
    verifier
        .verify_client_cert(leaf, intermediates, verification_time)
        .map_err(|_| TlsError::ClientChain)?;
    Ok(Validity {
        renew_at: issued_at + 2 * (lifetime / 3),
        expires_at,
    })
}

pub(super) fn read_bundle(file: File) -> Result<ClientPair, TlsError> {
    let mut bytes = Vec::new();
    BufReader::new(file)
        .take((MAX_BUNDLE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| TlsError::Storage)?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(TlsError::Storage);
    }
    let chain = rustls_pemfile::certs(&mut bytes.as_slice())
        .collect::<io::Result<Vec<_>>>()
        .map_err(|_| TlsError::Certificate)?;
    let key = rustls_pemfile::private_key(&mut bytes.as_slice())
        .map_err(|_| TlsError::Key)?
        .ok_or(TlsError::Key)?;
    Ok((chain, key))
}

fn persist(path: &Path, chain: &[CertificateDer<'_>], key: &KeyPair) -> io::Result<()> {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let mut bundle = Vec::new();
    for cert in chain {
        bundle.extend(pem::encode(&pem::Pem::new("CERTIFICATE", cert.to_vec())).bytes());
    }
    bundle.extend(key.serialize_pem().bytes());
    if bundle.len() > MAX_BUNDLE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Pilot credential bundle",
        ));
    }

    // Keep the matching certificate and private key in a single replacement.
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(&bundle)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    #[cfg(unix)]
    if let Err(error) = File::open(parent).and_then(|directory| directory.sync_all()) {
        tracing::warn!(%error, "could not sync promoted Pilot credential directory");
    }
    Ok(())
}

pub(super) struct RenewalSession<'a> {
    renewal: &'a Renewal,
    identity: &'a Identity,
    validity: Validity,
    next_attempt: Instant,
    pending: Option<(Uuid, KeyPair)>,
}

impl<'a> RenewalSession<'a> {
    pub(super) fn new(
        renewal: &'a Renewal,
        identity: &'a Identity,
        validity: Validity,
        retry_after: Instant,
    ) -> Self {
        let until_due = validity.renew_at.saturating_sub(UnixTime::now().as_secs());
        Self {
            renewal,
            identity,
            validity,
            next_attempt: retry_after.max(Instant::now() + Duration::from_secs(until_due)),
            pending: None,
        }
    }

    pub(super) async fn wait(&self) {
        sleep_until(self.next_attempt).await;
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn request(&mut self) -> Option<FromPilot> {
        self.next_attempt = Instant::now() + RENEWAL_RETRY;
        self.pending = None;
        let result = make_csr(self.identity, self.renewal.enrolled_key.as_deref());
        match result {
            Ok((key, csr_pem)) => {
                let request_id = Uuid::new_v4();
                self.pending = Some((request_id, key));
                Some(FromPilot::CertRenewalRequest {
                    request_id,
                    csr_pem,
                })
            }
            Err(error) => {
                tracing::warn!(%error, "Pilot certificate renewal delayed");
                None
            }
        }
    }

    pub(super) fn receive(
        &mut self,
        request_id: Uuid,
        chain_pem: Option<&str>,
    ) -> Option<Result<Credentials, &'static str>> {
        if self
            .pending
            .as_ref()
            .is_none_or(|(id, _)| *id != request_id)
        {
            return None;
        }
        let (_, key) = self.pending.take()?;
        let Some(chain_pem) = chain_pem else {
            tracing::warn!("console declined Pilot certificate renewal");
            return Some(Err("console declined Pilot certificate renewal"));
        };
        match self
            .renewal
            .stage(self.identity, self.validity, key, chain_pem)
        {
            Ok(credentials) => Some(Ok(credentials)),
            Err(error) => {
                tracing::warn!(%error, "Pilot certificate renewal rejected");
                Some(Err("Pilot rejected the renewed certificate"))
            }
        }
    }
}

fn make_csr(
    identity: &Identity,
    enrolled_key: Option<&str>,
) -> Result<(KeyPair, String), TlsError> {
    let key = match enrolled_key {
        Some(pem) => KeyPair::from_pem(pem),
        None => KeyPair::generate(),
    }
    .map_err(|_| TlsError::Csr)?;
    let uri = identity.san_uri().try_into().map_err(|_| TlsError::Csr)?;
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![SanType::URI(uri)];
    let csr = params
        .serialize_request(&key)
        .and_then(|request| request.pem())
        .map_err(|_| TlsError::Csr)?;
    Ok((key, csr))
}

#[cfg(test)]
mod tests {
    use rcgen::PublicKeyData;

    #[test]
    fn assessment_renewal_reuses_the_enrolled_key() {
        let original = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let identity = Identity {
            account_id: "example".into(),
            pilot_id: "fixture".into(),
        };
        let (same, csr) = make_csr(&identity, Some(&original.serialize_pem())).unwrap();
        let (other, _) = make_csr(&identity, None).unwrap();
        assert_eq!(
            same.subject_public_key_info(),
            original.subject_public_key_info()
        );
        assert_ne!(
            other.subject_public_key_info(),
            original.subject_public_key_info()
        );
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
    }
    use super::*;
    use rcgen::{BasicConstraints, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa};

    #[test]
    fn rejects_wrong_san_ca_key_and_client_usage_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let client_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        let bundle = dir.path().join("renewed.pem");
        let identity = Identity {
            account_id: "account".into(),
            pilot_id: "pilot".into(),
        };
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let trusted =
            CertifiedIssuer::self_signed(ca.clone(), KeyPair::generate().unwrap()).unwrap();
        let untrusted = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = params.not_before + time::Duration::days(30);
        params.subject_alt_names = vec![SanType::URI(identity.san_uri().try_into().unwrap())];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &trusted).unwrap();
        std::fs::write(&ca_path, trusted.pem()).unwrap();
        std::fs::write(&client_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let (_, renewal) = Renewal::load(
            Some(&ca_path),
            &client_path,
            &key_path,
            &ca_path,
            &bundle,
            &identity,
        )
        .unwrap();

        let wrong_identity = Identity {
            pilot_id: "other".into(),
            ..identity.clone()
        };
        let wrong_ca = params.signed_by(&key, &untrusted).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let wrong_usage = params.signed_by(&key, &trusted).unwrap();
        let previous = Validity {
            renew_at: 0,
            expires_at: 1,
        };
        assert!(matches!(
            renewal.stage(
                &wrong_identity,
                previous,
                KeyPair::generate().unwrap(),
                &cert.pem()
            ),
            Err(TlsError::Identity)
        ));
        for certificate in [wrong_ca, wrong_usage] {
            assert!(matches!(
                renewal.stage(
                    &identity,
                    previous,
                    KeyPair::generate().unwrap(),
                    &certificate.pem()
                ),
                Err(TlsError::ClientChain)
            ));
        }
        assert!(matches!(
            renewal.stage(
                &identity,
                previous,
                KeyPair::generate().unwrap(),
                &cert.pem()
            ),
            Err(TlsError::Configuration)
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        for (not_before, not_after) in [
            (now, now + time::Duration::days(31)),
            (
                now + time::Duration::minutes(6),
                now + time::Duration::days(30),
            ),
        ] {
            params.not_before = not_before;
            params.not_after = not_after;
            let outside_limits = params.signed_by(&key, &trusted).unwrap();
            let same_key = KeyPair::from_pem(&key.serialize_pem()).unwrap();
            assert!(matches!(
                renewal.stage(&identity, previous, same_key, &outside_limits.pem()),
                Err(TlsError::ClientChain)
            ));
        }
        assert!(!bundle.exists());
    }
}
