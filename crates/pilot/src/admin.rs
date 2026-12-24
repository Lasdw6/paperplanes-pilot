use crate::Pilot;
use pilot_link::LocalLink;
use pilot_proto::Identity;
use runtime_client::HttpRuntime;
use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};

pub struct Server {
    listener: UnixListener,
    path: PathBuf,
}

impl Server {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("socket requires a private directory"))?;
        let metadata = fs::symlink_metadata(parent)?;
        let uid = rustix::process::geteuid().as_raw();
        if !metadata.is_dir()
            || metadata.mode() & 0o022 != 0
            || (metadata.uid() != 0 && metadata.uid() != uid)
        {
            return Err(io::Error::other(
                "socket requires a directory controlled by root or the service user",
            ));
        }
        let listener = UnixListener::bind(path)?;
        let server = Self {
            listener,
            path: path.into(),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(server)
    }

    pub async fn serve(self, link: LocalLink, pilot: Arc<Pilot<HttpRuntime>>, identity: Identity) {
        let mut requests = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = requests.join_next(), if !requests.is_empty() => {}
                client = self.listener.accept(), if requests.len() < 4 => {
                    let Ok((mut stream, _)) = client else { return };
                    if !stream.peer_cred().is_ok_and(|peer| {
                        let uid = rustix::process::geteuid().as_raw();
                        peer.uid() == 0 || peer.uid() == uid
                    }) {
                        continue;
                    }
                    let (link, pilot, identity) = (link.clone(), pilot.clone(), identity.clone());
                    requests.spawn(async move {
                        let mut request = Vec::new();
                        timeout(Duration::from_secs(2), (&mut stream).take(16).read_to_end(&mut request))
                            .await.map_err(io::Error::other)??;
                        let response = match request.as_slice() {
                            b"status\n" => {
                                let journal = pilot.journal_status().await;
                                let status = link.status();
                                let readiness = if status.hosted_reconciled { "hosted-reconciled\n" } else { "" };
                                format!("{}\n{}\n{}\n{journal}\n{readiness}",
                                    identity.account_id, identity.pilot_id, status.connected)
                            }
                            b"renew\n" => match link.renew().await {
                                Ok(()) => "ok".into(),
                                Err(error) => error.into(),
                            },
                            _ => return Ok(()),
                        };
                        timeout(Duration::from_secs(2), stream.write_all(response.as_bytes()))
                            .await.map_err(io::Error::other)??;
                        Ok::<(), io::Error>(())
                    });
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn request(path: &Path, command: &[u8], limit: Duration) -> io::Result<String> {
    timeout(limit, async {
        let mut stream = UnixStream::connect(path).await?;
        stream.write_all(command).await?;
        stream.shutdown().await?;
        let mut response = String::new();
        stream.take(1024).read_to_string(&mut response).await?;
        Ok(response)
    })
    .await
    .map_err(io::Error::other)?
}

pub async fn status(path: &Path, identity: &Identity) -> Option<(bool, String)> {
    let response = request(path, b"status\n", Duration::from_secs(25))
        .await
        .ok()?;
    let mut fields = response.lines();
    if fields.next()? != identity.account_id || fields.next()? != identity.pilot_id {
        return None;
    }
    let connected = fields.next()?.parse().ok()?;
    let journal = fields.next()?.into();
    Some((connected, journal))
}

pub async fn renew(path: &Path) -> io::Result<()> {
    match request(path, b"renew\n", Duration::from_secs(60)).await {
        Ok(result) if result == "ok" => Ok(()),
        Ok(reason) if !reason.is_empty() => Err(io::Error::other(reason)),
        _ => Err(io::Error::other(
            "could not reach the running Pilot service",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pilot_audit::Audit;
    use pilot_guard::{Guard, Policy};
    use pilot_link::LinkControl;

    #[tokio::test]
    async fn private_socket_reports_local_state_and_rejects_disconnected_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let server = Server::bind(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let identity = Identity {
            account_id: "account-1".into(),
            pilot_id: "pilot-1".into(),
        };
        let journal = dir.path().join("used-approvals.log");
        let policy = Policy {
            allowed_ops: [pilot_proto::Op::SandboxesDelete].into(),
            replay_journal: Some(journal.clone()),
            ..Policy::default()
        };
        policy.init_state().unwrap();
        let guard = Guard::new(policy, identity.clone()).unwrap();
        let runtime = HttpRuntime::new(
            "http://127.0.0.1:8080".parse().unwrap(),
            "operate".into(),
            "admin".into(),
        )
        .unwrap();
        let pilot = Arc::new(Pilot::new(
            identity.clone(),
            guard,
            runtime,
            Audit::open(None).unwrap(),
        ));
        let (_control, link) = LinkControl::channel();
        let task = tokio::spawn(server.serve(link, pilot, identity.clone()));
        assert_eq!(
            status(&path, &identity).await,
            Some((false, "healthy".into()))
        );
        fs::remove_file(&journal).unwrap();
        assert_eq!(
            status(&path, &identity).await,
            Some((false, "missing or unavailable".into()))
        );
        fs::write(&journal, []).unwrap();
        assert_eq!(
            status(&path, &identity).await,
            Some((false, "replaced or unavailable".into()))
        );
        assert_eq!(
            renew(&path).await.unwrap_err().to_string(),
            "Pilot is disconnected from the console"
        );
        task.abort();
        let _ = task.await;
        assert!(!path.exists());
    }
}
