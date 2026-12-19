//! The daemon-backed peer source against a fake daemon on a real Unix socket.
//!
//! The IPC socket path is process-global and can be set only once, so every
//! assertion about [`DaemonPeers`] lives in this binary and in this one test: a
//! second test setting the path again would fail whichever ran second.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::Uri;
use irohif_cache::daemon::DaemonPeers;
use irohif_cache::router::{PeerSource, Upstream};
use irohif_proto::ipc::{
    self, IpcMessage, NetworkRole, NetworkStatus, NodeStatus, PeerState, PeerStatus,
};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

/// The cache window inside `DaemonPeers` is two seconds; wait it out before
/// expecting a fresh round trip.
const PAST_THE_CACHE: Duration = Duration::from_millis(2100);

/// A deterministic endpoint id, so a peer's short name can be asserted on.
fn endpoint_id(byte: u8) -> iroh::EndpointId {
    iroh::SecretKey::from_bytes(&[byte; 32]).public()
}

/// One peer at `200::<byte>`.
fn peer(byte: u8, hostname: Option<&str>, state: PeerState) -> PeerStatus {
    PeerStatus {
        endpoint_id: endpoint_id(byte),
        ipv6: Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, u16::from(byte)),
        hostname: hostname.map(str::to_owned),
        user_identity: None,
        is_own_device: false,
        incompatible: false,
        connection: None,
        rtt_high: false,
        state,
        exit_node: false,
        exit_in_use: false,
        is_coordinator: false,
    }
}

/// A status reply listing `peers` in one network. The rest of the fields are
/// noise for these tests.
fn status(peers: Vec<PeerStatus>) -> NodeStatus {
    NodeStatus {
        endpoint_id: endpoint_id(0),
        mdns_enabled: false,
        active: true,
        identity: None,
        daemon_version: String::new(),
        networks: vec![NetworkStatus {
            name: "work".to_owned(),
            role: NetworkRole::Member,
            mode: None,
            my_ipv6: Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 1),
            my_hostname: Some("self".to_owned()),
            network_key: None,
            member_count: peers.len(),
            peers,
            pending_suggestions: 0,
            pending_requests: 0,
            aliases: BTreeMap::new(),
            ephemeral_ttl_secs: None,
            my_exit_node: None,
            exit_offering: false,
            incompatible: None,
            group: None,
            created_at: None,
        }],
        packets_rx: 0,
        packets_tx: 0,
        bytes_rx: 0,
        bytes_tx: 0,
        pending_files: 0,
        pending_connects: 0,
        connection_errors: Vec::new(),
        pending_networks: Vec::new(),
        inactive_networks: Vec::new(),
        lan_peers: Vec::new(),
        network_groups: Vec::new(),
    }
}

/// A fake daemon: answers every `Status` with [`status`] and counts the requests
/// it served, so the test can tell a reused answer from a new round trip.
struct Daemon {
    path: PathBuf,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Daemon {
    async fn start(dir: &Path, peers: Vec<PeerStatus>) -> Self {
        let path = dir.join("irohif.sock");
        let listener = UnixListener::bind(&path).expect("bind the fake daemon socket");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let peers = peers.clone();
                tokio::spawn(async move {
                    let mut framed = ipc::framed(stream);
                    while let Ok(request) = ipc::recv(&mut framed).await {
                        let reply = match request {
                            IpcMessage::Status => IpcMessage::StatusResponse(status(peers.clone())),
                            other => IpcMessage::Error {
                                message: format!("unexpected request: {other:?}"),
                            },
                        };
                        if ipc::send(&mut framed, reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            path,
            requests,
            task,
        }
    }

    /// How many connections the fake daemon has accepted, i.e. how many round
    /// trips the source made.
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// The base URL of the upstream named `name`, if there is one.
fn base_of(live: &[Upstream], name: &str) -> Option<Uri> {
    live.iter()
        .find(|upstream| upstream.name == name)
        .map(|upstream| upstream.base.clone())
}

/// A base URL as the test expects it.
fn uri(url: &str) -> Uri {
    url.parse().expect("a test url")
}

fn names(live: &[Upstream]) -> Vec<String> {
    live.iter().map(|upstream| upstream.name.clone()).collect()
}

#[tokio::test]
async fn daemon_peers_follow_the_daemon() {
    let dir = tempfile::tempdir().expect("a directory for the socket");
    ipc::set_socket_path(dir.path().join("irohif.sock"))
        .expect("the socket path is set once per process");

    let daemon = Daemon::start(
        dir.path(),
        vec![
            peer(6, Some("b"), PeerState::Active),
            peer(7, None, PeerState::Active),
            peer(8, Some("away"), PeerState::Offline),
        ],
    )
    .await;
    let sources = DaemonPeers::new(None, 5000);

    let live = sources.live_peers().await;
    assert_eq!(
        live.len(),
        2,
        "only peers with a live connection are asked: {:?}",
        names(&live)
    );
    assert_eq!(
        base_of(&live, "b"),
        Some(uri("http://[200::6]:5000")),
        "the address is bracketed and carries the configured port"
    );
    assert_eq!(
        base_of(&live, &endpoint_id(7).fmt_short().to_string()),
        Some(uri("http://[200::7]:5000")),
        "a peer without a hostname is named by its short id: {:?}",
        names(&live)
    );
    assert_eq!(daemon.requests(), 1, "one Status round trip");

    let again = sources.live_peers().await;
    assert_eq!(names(&again), names(&live), "the answer does not change");
    assert_eq!(
        daemon.requests(),
        1,
        "an answer younger than two seconds is reused"
    );

    // The daemon goes away: no socket to connect to, no peers to ask. It is not
    // an error the caller has to handle, and the empty answer is cached too.
    drop(daemon);
    tokio::time::sleep(PAST_THE_CACHE).await;
    assert!(
        sources.live_peers().await.is_empty(),
        "a daemon that is gone means no peers"
    );
    assert!(
        sources.live_peers().await.is_empty(),
        "and stays that way within the cache window"
    );
}
