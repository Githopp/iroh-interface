//! The TOML configuration file.
//!
//! Every field has a default, so an empty file is a working loopback-only
//! router. `deny_unknown_fields` is deliberate: a misspelled key in a file that
//! decides where NARs are fetched from should fail loudly at startup, not
//! silently fall back to a default.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use serde::Deserialize;

/// The port the cache server (harmonia, nix-serve, ...) listens on, on every
/// peer. Nix's own default, so a peer needs no extra setup.
const DEFAULT_UPSTREAM_PORT: u16 = 5000;

/// `irohif-cache`'s configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to serve on. Loopback by default: the mesh peer's cache is
    /// reached through the daemon's own address, and Nix runs on the same host.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Priority advertised in `/nix-cache-info`; lower is preferred by Nix. The
    /// default beats Nix's implicit `40`, so a path a peer has is fetched over
    /// the mesh rather than from the internet.
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Port of the cache server on every peer.
    #[serde(default = "default_upstream_port")]
    pub upstream_port: u16,
    /// Peer names to ask. Empty means every live peer. Set it to keep a slow or
    /// untrusted peer from being asked, or to pin a fixed set.
    #[serde(default)]
    pub peers: Vec<String>,
    /// The mesh to take peers from, by the name `irohif status` shows. `None` (the
    /// default) asks every network the daemon is in; set it to keep a build on
    /// one team's machines when this host is in several.
    #[serde(default)]
    pub mesh: Option<String>,
    /// Path to the irohif daemon's IPC socket. `None` (the default) uses the
    /// daemon's own default, `/var/run/irohif/irohif.sock`. Set it to read the
    /// peers of a daemon started on another socket.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Per-peer budget for one narinfo lookup, in milliseconds. It bounds the
    /// whole exchange, connection included, so one hung peer costs the build at
    /// most this much before the cache answers `404`.
    #[serde(default = "default_narinfo_timeout_ms")]
    pub narinfo_timeout_ms: u64,
    /// How long a NAR download may go without a single byte from the peer, in
    /// milliseconds. A peer that loses power or goes to sleep closes nothing, so
    /// without a limit here the build would wait out Nix's own, 300 seconds. It
    /// is no limit on the whole download: a slow peer that keeps sending is
    /// never cut off.
    #[serde(default = "default_nar_stall_timeout_ms")]
    pub nar_stall_timeout_ms: u64,
    /// How long a peer that missed an answer is left out of the narinfo lookups,
    /// at most, in milliseconds. It is asked again sooner when it answers sooner.
    /// 0 asks every peer every time.
    #[serde(default = "default_silent_peer_pause_ms")]
    pub silent_peer_pause_ms: u64,
    /// Fixed peer list, used instead of asking the daemon whenever it is
    /// non-empty. Empty (the default) means the peers come from the daemon.
    #[serde(default)]
    pub static_peers: Vec<StaticPeer>,
}

/// One `[[static_peers]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPeer {
    /// The peer name, as it appears in the mesh. It also names the peer in the
    /// `/peer/<name>/...` NAR URLs this router writes.
    pub name: String,
    /// The cache server's base URL, e.g. `http://[2d4::1]:5000`. Plain HTTP
    /// only: the transport is the mesh, which is already encrypted.
    pub url: String,
}

impl Config {
    /// Read and parse the file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Parse configuration text. Split out from [`Config::load`] so tests do not
    /// need a file.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        toml::from_str(text).context("invalid configuration")
    }

    /// The per-peer narinfo budget.
    pub fn narinfo_timeout(&self) -> Duration {
        Duration::from_millis(self.narinfo_timeout_ms)
    }

    /// The longest silence a NAR download survives.
    pub fn nar_stall_timeout(&self) -> Duration {
        Duration::from_millis(self.nar_stall_timeout_ms)
    }

    /// The longest time a silent peer is left out of the lookups.
    pub fn silent_peer_pause(&self) -> Duration {
        Duration::from_millis(self.silent_peer_pause_ms)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            priority: default_priority(),
            upstream_port: default_upstream_port(),
            peers: Vec::new(),
            mesh: None,
            socket: None,
            narinfo_timeout_ms: default_narinfo_timeout_ms(),
            nar_stall_timeout_ms: default_nar_stall_timeout_ms(),
            silent_peer_pause_ms: default_silent_peer_pause_ms(),
            static_peers: Vec::new(),
        }
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 5005))
}

fn default_priority() -> u32 {
    30
}

fn default_upstream_port() -> u16 {
    DEFAULT_UPSTREAM_PORT
}

fn default_narinfo_timeout_ms() -> u64 {
    2000
}

/// As long as the mesh itself waits before it is sure that a peer is gone: iroh
/// drops a direct path after 15 seconds of silence and a relayed one after 30. A
/// shorter limit would end downloads that a change of path still saves.
fn default_nar_stall_timeout_ms() -> u64 {
    30_000
}

/// The mesh takes about 30 seconds to notice a machine that vanished. With this
/// pause only two or three lookups wait for it in that time, instead of all. It
/// is a limit at all so that a peer is never left out for good because it does
/// not answer the one question the router asks meanwhile.
fn default_silent_peer_pause_ms() -> u64 {
    10_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_all_defaults() {
        let config = Config::parse("").expect("empty config parses");
        assert_eq!(config.listen, "127.0.0.1:5005".parse().unwrap());
        assert_eq!(config.priority, 30);
        assert_eq!(config.upstream_port, 5000);
        assert!(config.peers.is_empty());
        assert_eq!(config.mesh, None, "every mesh by default");
        assert_eq!(config.socket, None, "the daemon's default socket");
        assert_eq!(config.narinfo_timeout_ms, 2000);
        assert_eq!(config.narinfo_timeout(), Duration::from_millis(2000));
        assert_eq!(config.nar_stall_timeout(), Duration::from_secs(30));
        assert_eq!(config.silent_peer_pause(), Duration::from_secs(10));
        assert!(config.static_peers.is_empty());
    }

    #[test]
    fn unknown_field_is_an_error() {
        let err = Config::parse("priorty = 40\n").expect_err("unknown key is rejected");
        let text = format!("{err:#}");
        assert!(
            text.contains("priorty"),
            "error should name the unknown field: {text}"
        );
    }

    #[test]
    fn unknown_field_in_a_static_peer_is_an_error() {
        Config::parse("[[static_peers]]\nname = \"a\"\nurl = \"http://[2d4::1]:5000\"\n")
            .expect("known fields parse");
        Config::parse("[[static_peers]]\nname = \"a\"\nuurl = \"http://[2d4::1]:5000\"\n")
            .expect_err("unknown key is rejected");
    }

    #[test]
    fn fields_round_trip_through_toml() {
        let config = Config::parse(
            r#"
listen = "0.0.0.0:9000"
priority = 10
upstream_port = 5001
peers = ["b"]
mesh = "work"
socket = "/run/irohif/other.sock"
narinfo_timeout_ms = 250
nar_stall_timeout_ms = 9000

[[static_peers]]
name = "b"
url = "http://[2d4::2]:5001"
"#,
        )
        .expect("valid config parses");
        assert_eq!(config.listen, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(config.priority, 10);
        assert_eq!(config.upstream_port, 5001);
        assert_eq!(config.peers, ["b"]);
        assert_eq!(config.mesh.as_deref(), Some("work"));
        assert_eq!(
            config.socket.as_deref(),
            Some(Path::new("/run/irohif/other.sock"))
        );
        assert_eq!(config.narinfo_timeout(), Duration::from_millis(250));
        assert_eq!(config.nar_stall_timeout(), Duration::from_secs(9));
        assert_eq!(config.static_peers.len(), 1);
        assert_eq!(config.static_peers[0].name, "b");
        assert_eq!(config.static_peers[0].url, "http://[2d4::2]:5001");
    }

    #[test]
    fn load_reads_a_file_and_names_a_missing_one() {
        let dir = std::env::temp_dir().join(format!("irohif-cache-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("irohif-cache.toml");
        std::fs::write(&path, "priority = 7\n").expect("write config");

        let config = Config::load(&path).expect("config loads");
        assert_eq!(config.priority, 7);

        std::fs::remove_file(&path).expect("remove config");
        std::fs::remove_dir(&dir).expect("remove temp dir");

        let err = Config::load(&path).expect_err("missing file is an error");
        let text = format!("{err:#}");
        assert!(
            text.contains("irohif-cache.toml"),
            "error names the path: {text}"
        );
    }
}
