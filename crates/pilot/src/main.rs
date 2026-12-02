use clap::{Parser, Subcommand};
use pilot::Pilot;
use pilot_audit::Audit;
use pilot_guard::{Config, ConfigError, Enrollment, EnrollmentError, Guard};
use pilot_link::{Link, Renewal, load_tls};
use runtime_client::HttpRuntime;
use std::{path::PathBuf, process::ExitCode};
use tokio::sync::watch;

#[derive(Parser)]
#[command(about = "Operate a self-hosted Paperplanes runtime through an outbound console link")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the outbound Pilot link
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate the local policy and TLS files
    CheckConfig {
        #[arg(long)]
        config: PathBuf,
    },
    /// Provision the approval journal for a new Pilot with approval verification
    InitState {
        #[arg(long)]
        config: PathBuf,
    },
    /// Manage passkeys on the Pilot host
    ApprovalKey {
        #[arg(long, global = true, default_value = "/etc/pilot/pilot.toml")]
        config: PathBuf,
        #[command(subcommand)]
        command: ApprovalKeyCommand,
    },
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
    Tls(#[from] pilot_link::TlsError),
    #[error("runtime operate/admin bearer tokens must both be set, valid and distinct")]
    Credential,
    #[error("could not open the audit output")]
    Audit(#[source] std::io::Error),
    #[error(transparent)]
    Handler(#[from] pilot_link::HandlerError),
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    match execute(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pilot: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn execute(cli: Cli) -> Result<(), Error> {
    let (path, check) = match cli.command {
        Command::Version => {
            println!("pilot {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Command::InitState { config } => {
            let mut config = Config::load(&config)?;
            let enrollment = Enrollment::lock(&config)?;
            config.load_approval_keys(enrollment.as_ref())?;
            config.policy.init_state()?;
            println!("approval journal provisioned");
            return Ok(());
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
            return Ok(());
        }
        Command::CheckConfig { config } => (config, true),
        Command::Run { config } => (config, false),
    };
    let mut config = Config::load(&path)?;
    // Hold the lock until the service exits so a removal cannot leave a live verifier.
    let enrollment = Enrollment::lock(&config)?;
    config.load_approval_keys(enrollment.as_ref())?;
    let Config {
        identity,
        console,
        runtime,
        policy,
        audit,
    } = config;
    let (tls, renewal) = if let Some((ca, bundle)) = console
        .client_ca_cert
        .as_deref()
        .zip(console.renewed_credentials.as_deref())
    {
        let (tls, renewal) = Renewal::load(
            &console.ca_cert,
            &console.client_cert,
            &console.client_key,
            ca,
            bundle,
            &identity,
        )?;
        (tls, Some(renewal))
    } else {
        (
            load_tls(
                &console.ca_cert,
                &console.client_cert,
                &console.client_key,
                &identity,
            )?,
            None,
        )
    };
    if check {
        println!("configuration is valid");
        return Ok(());
    }
    let capabilities = policy.capabilities();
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
        pilot_version: env!("CARGO_PKG_VERSION"),
    };
    let pilot = Pilot::new(identity, guard, runtime, audit);
    let (stop, shutdown) = watch::channel(false);
    let signal = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(true);
    });
    let result = link.run(&pilot, shutdown).await;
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
