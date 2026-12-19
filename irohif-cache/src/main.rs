//! `irohif-cache`: the always-up substituter Nix points at on an irohif mesh.
//!
//! One process, one listener, no state: it answers `/nix-cache-info` itself and
//! forwards everything else to the caches of the peers that are online right
//! now. Which peers those are comes from the irohif daemon, or from a fixed
//! `[[static_peers]]` list when the configuration has one.

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Parser;
use http::Uri;
use irohif_cache::config::Config;
use irohif_cache::daemon::DaemonPeers;
use irohif_cache::router::{PeerSource, Router, StaticPeers, Upstream};
use irohif_proto::ipc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "One always-up Nix binary cache for an irohif mesh")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,

    /// Address to serve on, overriding the configuration file.
    #[arg(long, value_name = "ADDR")]
    listen: Option<SocketAddr>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `RUST_LOG` wins when set. Color only on a terminal: under a service
    // manager stderr is a pipe to the journal, and escape codes would end up
    // verbatim in syslog.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut config = Config::load(&args.config)?;
    if let Some(listen) = args.listen {
        config.listen = listen;
    }

    // The IPC path is process-global and can be set only once, so it is chosen
    // here, before anything tries to connect.
    if let Some(socket) = &config.socket {
        ipc::set_socket_path(socket.clone())
            .with_context(|| format!("selecting the socket {}", socket.display()))?;
    }

    // A fixed peer list wins over the daemon: it is what a host without a
    // running daemon, or a test, configures.
    if config.static_peers.is_empty() {
        let peers_from = match &config.mesh {
            Some(mesh) => format!("the irohif daemon on mesh `{mesh}`"),
            None => "the irohif daemon on every mesh".to_owned(),
        };
        let source = DaemonPeers::new(config.mesh.clone(), config.upstream_port);
        serve(config, source, &peers_from).await
    } else {
        let peers = static_peers(&config)?;
        let peers_from = format!("{} peers from [[static_peers]]", peers.len());
        serve(config, StaticPeers(peers), &peers_from).await
    }
}

/// Bind [`Config::listen`] and serve until the listener fails or a signal
/// arrives.
///
/// Generic over the peer source so the daemon-backed and the static one share
/// the startup and shutdown path; `peers_from` is what the startup line reports
/// they came from.
async fn serve<S: PeerSource>(config: Config, source: S, peers_from: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    tracing::info!(
        listen = %config.listen,
        priority = config.priority,
        peers_from,
        "irohif-cache listening"
    );

    let router = Router::new(config, source);
    tokio::select! {
        result = router.serve(listener) => result,
        () = shutdown() => {
            tracing::info!("shutting down");
            Ok(())
        }
    }
}

/// Turn the configured `[[static_peers]]` into upstreams.
fn static_peers(config: &Config) -> anyhow::Result<Vec<Upstream>> {
    config
        .static_peers
        .iter()
        .map(|peer| {
            let base: Uri = peer
                .url
                .parse()
                .with_context(|| format!("parsing the url of peer `{}`", peer.name))?;
            // The transport is the mesh, which is already encrypted, so the
            // upstream is plain HTTP; anything else would need TLS we do not
            // pull in.
            anyhow::ensure!(
                base.scheme_str() == Some("http"),
                "peer `{}` must have an http url, not `{}`",
                peer.name,
                peer.url
            );
            anyhow::ensure!(
                base.authority().is_some(),
                "peer `{}` must name a host, not `{}`",
                peer.name,
                peer.url
            );
            Ok(Upstream {
                name: peer.name.clone(),
                base,
            })
        })
        .collect()
}

/// Resolve on SIGTERM or `ctrl-c`, so a service manager can stop the cache
/// without cutting a NAR download short.
async fn shutdown() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "cannot listen for ctrl-c");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        let signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        match signal {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
