use clap::{Parser, Subcommand};
use pilot::{Hosted, Pilot};
use pilot_audit::Audit;
use pilot_guard::{Config, ConfigError, Enrollment, EnrollmentError, Guard};
use pilot_link::{Link, Renewal, certificate_expiry, load_tls};
use runtime_client::HttpRuntime;
use rustls::ClientConfig;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

#[cfg(unix)]
use pilot::admin;
#[cfg(target_os = "linux")]
mod assessment;
#[cfg(target_os = "linux")]
mod datacenter;
#[cfg(unix)]
mod setup;

const CONFIG: &str = "/etc/pilot/pilot.toml";
#[cfg(unix)]
const ADMIN_SOCKET: &str = "/run/pilot/admin.sock";
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    version,
    about = "Operate a self-hosted Paperplanes runtime through an outbound console link"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install an enrollment bundle and start the system service
    #[cfg(unix)]
    Setup(Box<setup::Options>),
    /// Configure S3 state backup on this hosted runtime
    #[cfg(target_os = "linux")]
    ConfigureBackup(Box<setup::BackupOptions>),
    /// Assess this Linux host without a Paperplanes account or network access
    #[cfg(target_os = "linux")]
    Assess {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        hide_image_names: bool,
    },
    /// Connect this host in read-only mode
    #[cfg(target_os = "linux")]
    Connect(datacenter::Connect),
    /// Remove the read-only data center Pilot
    #[cfg(target_os = "linux")]
    Disconnect {
        #[arg(long, required = true)]
        remove: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    AssessCollectorInternal,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    AssessNetworkInternal,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    DatacenterInstallWorkerInternal,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    DatacenterCheckDiskInternal,
    /// Remove a data center install from this server when the Console cannot
    #[cfg(target_os = "linux")]
    DatacenterRemove {
        /// Plan digest shown in the Console for this install
        #[arg(long)]
        plan_sha256: String,
        /// The sandbox disk is broken or gone. Remove everything else and leave the disk alone
        #[arg(long)]
        disk_lost: bool,
    },
    /// Start the outbound Pilot link
    Run {
        /// Start the data center link without runtime configuration or tokens
        #[cfg(target_os = "linux")]
        #[arg(long, conflicts_with_all = ["config", "admin_socket"])]
        assess_only: bool,
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
        #[cfg(unix)]
        #[arg(long)]
        admin_socket: Option<PathBuf>,
    },
    /// Validate the local policy and TLS files
    CheckConfig {
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Provision the approval journal for a new Pilot with approval verification
    InitState {
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Provision an authorized hosted enrollment or record the identity of an intact journal
    InitHostedState {
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
        /// Independently verified SHA-256 of the enrollment, required for a new journal
        #[arg(long)]
        enrollment_sha256: Option<String>,
        /// Use console-approved replacement credentials after losing the host
        #[arg(long, requires = "enrollment_sha256")]
        re_enroll: bool,
    },
    /// Recover a stopped Pilot from a verified journal and fence old delete proofs
    RecoverHostedState {
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
        #[arg(long)]
        backup: PathBuf,
        /// Authorization issuer Unix time through which earlier proofs may have been issued
        #[arg(long)]
        fence_through: Option<u64>,
    },
    /// Manage passkeys on the Pilot host
    ApprovalKey {
        #[arg(long, global = true, default_value = CONFIG)]
        config: PathBuf,
        #[command(subcommand)]
        command: ApprovalKeyCommand,
    },
    /// Show local config, credentials, connection, runtime and approval health
    Status {
        #[arg(long, default_value = CONFIG)]
        config: PathBuf,
        #[cfg(unix)]
        #[arg(long, default_value = ADMIN_SOCKET)]
        admin_socket: PathBuf,
    },
    /// Validate the passkey trust pinned by the customer
    CheckFleetTrust {
        #[arg(long)]
        trust: PathBuf,
    },
    /// Validate a hosted enrollment and its signer set against a local pin
    CheckHostedEnrollment {
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        sha256: String,
    },
    /// Verify an exact fleet manifest against keys installed by the customer gate
    VerifyFleetApproval {
        #[arg(long)]
        trust: PathBuf,
    },
    /// Request early certificate renewal from the running service
    #[cfg(unix)]
    Renew {
        #[arg(long, required = true)]
        now: bool,
        #[arg(long, default_value = ADMIN_SOCKET)]
        admin_socket: PathBuf,
    },
    /// Print the supported local host operations protocol
    HostOpsProtocol,
    #[command(hide = true)]
    HostOpsSignedReleases,
    /// Print the Pilot version
    Version,
}

#[derive(Subcommand)]
enum ApprovalKeyCommand {
    /// Issue a single-use registration challenge
    Challenge,
    /// Enroll a passkey from a raw WebAuthn registration export
    Add {
        #[arg(long)]
        registration: PathBuf,
    },
    /// Remove a passkey by its unpadded base64url credential ID
    Remove {
        #[arg(long)]
        credential_id: String,
    },
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),
    #[error(transparent)]
    HostedEnrollment(#[from] pilot::HostedEnrollmentError),
    #[error(transparent)]
    Tls(#[from] pilot_link::TlsError),
    #[error("runtime operate/admin bearer tokens must both be set, valid and distinct")]
    Credential,
    #[error("could not open the audit output")]
    Audit(#[source] std::io::Error),
    #[cfg(unix)]
    #[error(transparent)]
    Setup(#[from] setup::SetupError),
    #[cfg(unix)]
    #[error("local Pilot administration failed: {0}")]
    Admin(#[from] std::io::Error),
    #[error("Pilot status reported a problem")]
    Status,
    #[error("fleet approval or local trust was invalid")]
    FleetApproval,
    #[error(transparent)]
    Handler(#[from] pilot_link::HandlerError),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Datacenter(#[from] datacenter::Error),
}

fn fleet_passkeys(path: &std::path::Path) -> Result<Vec<pilot_guard::FleetPasskey>, Error> {
    let file = std::fs::File::open(path).map_err(|_| Error::FleetApproval)?;
    pilot_guard::FleetPasskey::read_pins(file).map_err(|_| Error::FleetApproval)
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "linux")]
    if matches!(
        cli.command,
        Command::Assess { .. }
            | Command::Connect(_)
            | Command::Disconnect { .. }
            | Command::AssessCollectorInternal
            | Command::AssessNetworkInternal
            | Command::DatacenterInstallWorkerInternal
            | Command::Run {
                assess_only: true,
                ..
            }
    ) {
        runtime.worker_threads(2);
    }
    let runtime = match runtime.enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("pilot: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(execute(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pilot: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn execute(cli: Cli) -> Result<(), Error> {
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::Assess {
            json,
            hide_image_names,
        } => {
            let report = tokio::time::timeout(
                std::time::Duration::from_secs(55),
                assessment::local(hide_image_names),
            )
            .await
            .map_err(|_| datacenter::Error::Message("Local assessment timed out."))?;
            if json {
                let report = assessment::encode(report).map_err(datacenter::Error::from)?;
                println!("{}", report.get());
            } else {
                assessment::print(&report);
            }
        }
        #[cfg(target_os = "linux")]
        Command::Connect(options) => datacenter::connect(options).await?,
        #[cfg(target_os = "linux")]
        Command::Disconnect { remove: _ } => datacenter::disconnect()?,
        #[cfg(target_os = "linux")]
        Command::AssessCollectorInternal => datacenter::collector().await?,
        #[cfg(target_os = "linux")]
        Command::AssessNetworkInternal => datacenter::network_helper().await?,
        #[cfg(target_os = "linux")]
        Command::DatacenterInstallWorkerInternal => datacenter::install_worker().await?,
        #[cfg(target_os = "linux")]
        Command::DatacenterCheckDiskInternal => datacenter::check_disk().await?,
        #[cfg(target_os = "linux")]
        Command::DatacenterRemove {
            plan_sha256,
            disk_lost,
        } => {
            datacenter::remove_install(&plan_sha256, disk_lost).await?;
        }
        #[cfg(unix)]
        Command::Setup(options) => setup::install(*options)?,
        #[cfg(target_os = "linux")]
        Command::ConfigureBackup(options) => setup::configure_backup(*options)?,
        #[cfg(unix)]
        Command::Renew {
            now: _,
            admin_socket,
        } => {
            admin::renew(&admin_socket).await?;
            println!("Pilot certificate renewed");
        }
        Command::Status {
            config,
            #[cfg(unix)]
            admin_socket,
        } => {
            show_status(
                &config,
                #[cfg(unix)]
                &admin_socket,
            )
            .await?;
        }
        Command::HostOpsProtocol => println!("2"),
        Command::HostOpsSignedReleases => println!("1"),
        Command::Version => {
            println!("pilot {}", env!("CARGO_PKG_VERSION"));
        }
        Command::CheckFleetTrust { trust } => {
            fleet_passkeys(&trust)?;
        }
        Command::CheckHostedEnrollment {
            trust,
            account_id,
            sha256,
        } => {
            Hosted::check_pinned_enrollment(&trust, account_id, &sha256)?;
        }
        Command::VerifyFleetApproval { trust } => {
            use std::io::Read;
            let keys = fleet_passkeys(&trust)?;
            let mut proof = Vec::new();
            std::io::stdin()
                .lock()
                .take(256 * 1024)
                .read_to_end(&mut proof)
                .map_err(|_| Error::FleetApproval)?;
            let proof: pilot_guard::FleetApproval =
                serde_json::from_slice(&proof).map_err(|_| Error::FleetApproval)?;
            if !proof.verifies(&keys) {
                return Err(Error::FleetApproval);
            }
        }
        Command::InitState { config } => {
            let config = Config::load(&config)?;
            config.approval_fingerprints()?;
            config.policy.init_state()?;
            println!("approval journal provisioned");
        }
        Command::InitHostedState {
            config,
            enrollment_sha256,
            re_enroll,
        } => {
            let config = Config::load(&config)?;
            let path = config
                .hosted_enrollment
                .as_deref()
                .ok_or(ConfigError::Invalid(
                    "configure hosted_enrollment before initializing hosted state",
                ))?;
            Hosted::init_state(
                path,
                &config,
                enrollment_sha256.as_deref(),
                re_enroll,
                || credentials(&config).map(|(tls, _)| (*tls).clone()),
            )
            .await?;
            println!("hosted state journal provisioned");
        }
        Command::RecoverHostedState {
            config,
            backup,
            fence_through,
        } => {
            let config = Config::load(&config)?;
            let path = config
                .hosted_enrollment
                .as_deref()
                .ok_or(ConfigError::Invalid(
                    "configure hosted_enrollment before recovering hosted state",
                ))?;
            Hosted::recover_state(path, &config.identity, &backup, fence_through)?;
            println!("hosted state journal recovered and outstanding delete proofs fenced");
        }
        Command::ApprovalKey { config, command } => {
            let config = Config::load(&config)?;
            let mut enrollment = Enrollment::lock(&config)?.ok_or(ConfigError::Invalid(
                "configure policy.approval_key_state for passkey enrollment",
            ))?;
            match command {
                ApprovalKeyCommand::Challenge => {
                    println!("{}", enrollment.challenge(&config.policy)?)
                }
                ApprovalKeyCommand::Add { registration } => {
                    enrollment.add(&config.policy, &registration)?;
                    if let Some(warning) = config.policy.attestation_policy.warning() {
                        eprintln!("WARNING: {warning}");
                    }
                }
                ApprovalKeyCommand::Remove { credential_id } => {
                    enrollment.remove(&credential_id)?
                }
            }
        }
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            config.approval_fingerprints()?;
            credentials(&config)?;
            if let Some(path) = &config.hosted_enrollment {
                Hosted::check_enrollment(path, &config.identity)?;
            }
            println!("configuration is valid");
        }
        #[cfg(target_os = "linux")]
        Command::Run {
            assess_only: true, ..
        } => datacenter::run().await?,
        Command::Run {
            #[cfg(target_os = "linux")]
                assess_only: _,
            config,
            #[cfg(unix)]
            admin_socket,
        } => {
            run(
                &config,
                #[cfg(unix)]
                admin_socket.as_deref(),
            )
            .await?;
        }
    }
    Ok(())
}

fn credentials(
    config: &Config,
) -> Result<(Arc<ClientConfig>, Option<Renewal>), pilot_link::TlsError> {
    let console = &config.console;
    if let Some((ca, bundle)) = console
        .client_ca_cert
        .as_deref()
        .zip(console.renewed_credentials.as_deref())
    {
        let (tls, renewal) = Renewal::load(
            console.ca_cert.as_deref(),
            &console.client_cert,
            &console.client_key,
            ca,
            bundle,
            &config.identity,
        )?;
        Ok((tls, Some(renewal)))
    } else {
        Ok((
            load_tls(
                console.ca_cert.as_deref(),
                &console.client_cert,
                &console.client_key,
                &config.identity,
            )?,
            None,
        ))
    }
}

async fn show_status(path: &Path, #[cfg(unix)] socket: &Path) -> Result<(), Error> {
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            println!("Configuration invalid");
            return Err(error.into());
        }
    };
    let keys = config.approval_fingerprints();
    let tls = credentials(&config);
    println!(
        "Configuration {}",
        if tls.is_ok() && keys.is_ok() {
            "valid"
        } else {
            "invalid"
        }
    );
    let expires = certificate_expiry(
        &config.console.client_cert,
        config.console.renewed_credentials.as_deref(),
    );
    println!(
        "Certificate expiry {}",
        expires.as_deref().unwrap_or("unavailable")
    );
    #[cfg(unix)]
    let live = admin::status(socket, &config.identity).await;
    #[cfg(not(unix))]
    let live: Option<(bool, String)> = None;
    let connected = live
        .as_ref()
        .map_or("service unavailable", |(connected, _)| {
            if *connected {
                "connected"
            } else {
                "disconnected"
            }
        });
    println!("Console {connected}");
    let runtime_ok = HttpRuntime::probe_health(&config.runtime.url).await.is_ok();
    println!(
        "Runtime {}",
        if runtime_ok {
            "reachable"
        } else {
            "unreachable or unhealthy"
        }
    );
    #[cfg(target_os = "linux")]
    if let Some(notice) = datacenter::notice() {
        println!("{notice}");
    }
    println!("Passkey policy {}", config.policy.attestation_policy.name());
    if let Some(rp) = &config.policy.approval_rp_id {
        println!("Passkey RP {rp}");
        println!(
            "Passkey origins {}",
            config.policy.approval_origins.join(", ")
        );
    }
    match &keys {
        Ok(keys) if keys.is_empty() => println!("Approval keys none"),
        Ok(keys) => {
            println!("Approval key fingerprints (SHA-256)");
            for key in keys {
                println!("  {key}");
            }
        }
        Err(_) => println!("Approval keys unavailable"),
    }
    let journal = live
        .as_ref()
        .and_then(|(_, journal)| (journal != "inactive").then_some(journal.as_str()))
        .unwrap_or_else(|| config.policy.journal_status());
    println!("Approval journal {journal}");
    if config
        .policy
        .allowed_ops
        .contains(&pilot_proto::Op::SandboxesDelete)
    {
        let ready = keys.as_ref().is_ok_and(|keys| !keys.is_empty()) && journal == "healthy";
        println!(
            "Sandbox deletes {}",
            if ready {
                "human approval required"
            } else {
                "disabled"
            }
        );
    }
    tls?;
    keys?;
    if !runtime_ok
        || live.as_ref().is_none_or(|(connected, _)| !connected)
        || !matches!(journal, "healthy" | "inactive" | "not configured")
    {
        return Err(Error::Status);
    }
    Ok(())
}

async fn run(path: &Path, #[cfg(unix)] socket: Option<&Path>) -> Result<(), Error> {
    let config = Config::load(path)?;
    config.approval_fingerprints()?;
    let (tls, renewal) = credentials(&config)?;
    let Config {
        identity,
        console,
        runtime,
        policy,
        audit,
        hosted_enrollment,
    } = config;
    let mut capabilities = policy.capabilities();
    if hosted_enrollment.is_some() {
        capabilities.retain(|op| Hosted::legacy_allowed(*op));
    }
    let allowed_profiles = policy.allowed_profiles();
    let guard = Guard::new(policy, identity.clone())?;
    let operate = std::env::var(&runtime.operate_token_env).map_err(|_| Error::Credential)?;
    let admin = std::env::var(&runtime.admin_token_env).map_err(|_| Error::Credential)?;
    let runtime = HttpRuntime::new(runtime.url, operate, admin).map_err(|_| Error::Credential)?;
    let audit =
        Audit::open(audit.as_ref().map(|audit| audit.file.as_path())).map_err(Error::Audit)?;

    let link = Link {
        url: console.url,
        tls,
        renewal,
        identity: identity.clone(),
        capabilities,
        allowed_profiles,
        pilot_version: env!("CARGO_PKG_VERSION"),
    };
    let mut pilot = Pilot::new(identity.clone(), guard, runtime, audit);
    if let Some(path) = &hosted_enrollment {
        pilot = pilot.with_hosted(path)?;
    }
    let pilot = Arc::new(pilot);
    let (stop, shutdown) = watch::channel(false);
    let signal = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(true);
    });
    #[cfg(unix)]
    let result = if let Some(path) = socket {
        let (control, local_link) = pilot_link::LinkControl::channel();
        let admin = admin::Server::bind(path)?;
        let server = tokio::spawn(admin.serve(local_link, pilot.clone(), identity));
        let result = link.run_with_control(&*pilot, shutdown, control).await;
        server.abort();
        let _ = server.await;
        result
    } else {
        link.run(&*pilot, shutdown).await
    };
    #[cfg(not(unix))]
    let result = link.run(&*pilot, shutdown).await;
    signal.abort();
    result?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
