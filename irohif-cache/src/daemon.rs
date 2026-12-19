//! The live peer list, asked of the local irohif daemon.
//!
//! Nix asks a substituter for hundreds of narinfos over one build, so a `Status`
//! round trip per narinfo would put the daemon's socket on the path of every
//! store path. The answer is therefore cached for [`CACHE_TTL`] and shared by
//! every request that arrives while it is stale: a build costs one round trip
//! every couple of seconds, and a burst of parallel narinfo lookups shares the
//! one that is already in flight.
//!
//! Only peers the daemon reports as [`PeerState::Active`] are asked. That state
//! means a live mesh connection exists right now; a peer without one would only
//! burn the narinfo budget on a dial that is unlikely to finish. The set is
//! cheap to recompute because the daemon reconnects in the background, so a peer
//! that comes back is in the answer within a couple of seconds — no restart, and
//! no client-visible transition beyond the paths starting to resolve again.
//!
//! A daemon that is down, slow, or answering something this build cannot read
//! means *no peers*, never an error. The router answers `404` for a path no peer
//! can serve, and Nix reads that as "not here, try the next substituter"; a
//! `5xx` or a dropped connection fails the build instead. Failing closed to an
//! empty list is what keeps this substituter always up. The transition is logged
//! once per change rather than once per narinfo, which in a build would be one
//! journal line per path.

use std::time::{Duration, Instant};

use anyhow::Context as _;
use http::Uri;
use irohif_proto::ipc::{self, IpcMessage, NodeStatus, PeerState};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::router::{PeerSource, Upstream};

/// How long one answer from the daemon is reused. Long enough to take the
/// socket off the per-narinfo path, short enough that a peer that joins or
/// leaves the mesh is picked up while the build that cares is still running.
const CACHE_TTL: Duration = Duration::from_secs(2);

/// The whole budget for one round trip: connect, request, reply. The daemon is
/// local, so a reply that takes longer than this is not coming; waiting on it
/// would hold up every narinfo queued behind the same lock.
const IPC_TIMEOUT: Duration = Duration::from_secs(1);

/// The peers a `Status` reply says are online.
///
/// `mesh` narrows the answer to the network of that name; `None` takes every
/// network the daemon is in. A peer is named by its hostname, which is what
/// `irohif status` shows and what the router puts in `/peer/<name>/` URLs, falling
/// back to the short endpoint id for a peer that has none.
///
/// The result is sorted by name and deduplicated: a peer shows up once per
/// network it shares with us, but `/peer/<name>/` has to resolve to exactly one
/// address, and a sorted list keeps the fan-out order stable.
pub fn upstreams_from_status(status: &NodeStatus, mesh: Option<&str>, port: u16) -> Vec<Upstream> {
    let mut upstreams = Vec::new();
    for network in &status.networks {
        if mesh.is_some_and(|mesh| network.name != mesh) {
            continue;
        }
        for peer in &network.peers {
            if peer.state != PeerState::Active {
                continue;
            }
            let name = match peer.hostname.as_deref() {
                Some(hostname) if !hostname.is_empty() => hostname.to_owned(),
                _ => peer.endpoint_id.fmt_short().to_string(),
            };
            // An IPv6 literal and a port always form a valid base URL; the
            // brackets are what keeps the colons in the address from reading as
            // the port separator.
            let base: Uri = format!("http://[{}]:{port}", peer.ipv6)
                .parse()
                .expect("an IPv6 literal and a port form a valid base url");
            upstreams.push(Upstream { name, base });
        }
    }
    // Ties on the name sort by address so which of two peers sharing a hostname
    // wins does not depend on the order the daemon happened to list networks in.
    upstreams.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.base.to_string().cmp(&b.base.to_string()))
    });
    upstreams.dedup_by(|a, b| a.name == b.name);
    upstreams
}

/// The last answer, and what it said about the daemon.
#[derive(Debug)]
struct Cache {
    /// The upstreams of the last answer; empty while the daemon is unreachable.
    upstreams: Vec<Upstream>,
    /// When [`Cache::upstreams`] was fetched, or `None` before the first one.
    fetched: Option<Instant>,
    /// Whether the last round trip succeeded, so only a change is logged.
    reachable: Option<bool>,
}

/// The peer source backed by the local irohif daemon.
#[derive(Debug)]
pub struct DaemonPeers {
    /// The one network to take peers from; `None` takes every network.
    mesh: Option<String>,
    /// The cache server's port on every peer.
    port: u16,
    /// Serializes refreshes: a request that arrives on a stale answer waits here
    /// and then reads the fresh one, instead of starting a second round trip.
    cache: Mutex<Cache>,
}

impl DaemonPeers {
    /// Build a source that asks the daemon about `mesh` (`None` for every
    /// network) and addresses the peer caches on `port`.
    pub fn new(mesh: Option<String>, port: u16) -> Self {
        Self {
            mesh,
            port,
            cache: Mutex::new(Cache {
                upstreams: Vec::new(),
                fetched: None,
                reachable: None,
            }),
        }
    }
}

/// One `Status` round trip, bounded by [`IPC_TIMEOUT`]. Anything but a
/// [`IpcMessage::StatusResponse`] is a failure: the caller turns it into "no
/// peers", so a surprising reply must not be read as an empty one.
async fn daemon_status() -> anyhow::Result<NodeStatus> {
    let round_trip = async {
        let mut stream = ipc::connect()
            .await
            .context("connecting to the irohif daemon")?;
        ipc::send(&mut stream, IpcMessage::Status)
            .await
            .context("sending a status request")?;
        match ipc::recv(&mut stream)
            .await
            .context("reading the status reply")?
        {
            IpcMessage::StatusResponse(status) => Ok(status),
            IpcMessage::Error { message } => {
                anyhow::bail!("the irohif daemon refused the request: {message}")
            }
            other => anyhow::bail!("unexpected reply to a status request: {other:?}"),
        }
    };
    timeout(IPC_TIMEOUT, round_trip)
        .await
        .map_err(|_| anyhow::anyhow!("the irohif daemon did not answer within {IPC_TIMEOUT:?}"))?
}

impl PeerSource for DaemonPeers {
    async fn live_peers(&self) -> Vec<Upstream> {
        let mut cache = self.cache.lock().await;
        if cache
            .fetched
            .is_some_and(|fetched| fetched.elapsed() < CACHE_TTL)
        {
            return cache.upstreams.clone();
        }

        match daemon_status().await {
            Ok(status) => {
                let upstreams = upstreams_from_status(&status, self.mesh.as_deref(), self.port);
                if cache.reachable == Some(false) {
                    tracing::warn!(
                        peers = upstreams.len(),
                        "the irohif daemon is answering again; peers are back"
                    );
                }
                cache.reachable = Some(true);
                cache.upstreams = upstreams;
            }
            Err(err) => {
                if cache.reachable != Some(false) {
                    // Only on the change: a daemon that stays down would
                    // otherwise log once per narinfo of every build.
                    let err = format!("{err:#}");
                    tracing::warn!(
                        error = %err,
                        "cannot ask the irohif daemon which peers are online; answering with no peers"
                    );
                }
                cache.reachable = Some(false);
                cache.upstreams = Vec::new();
            }
        }
        cache.fetched = Some(Instant::now());
        cache.upstreams.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv6Addr;

    use irohif_proto::ipc::{NetworkRole, NetworkStatus, NodeStatus, PeerState, PeerStatus};

    use super::*;

    /// An endpoint id that is the same every run, so the name of a peer without
    /// a hostname can be asserted on.
    fn endpoint_id(byte: u8) -> iroh::EndpointId {
        iroh::SecretKey::from_bytes(&[byte; 32]).public()
    }

    /// One peer at `200::<byte>`, so the address in its upstream is predictable.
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

    /// A network with `peers` in it; every other field is noise for these tests.
    fn network(name: &str, peers: Vec<PeerStatus>) -> NetworkStatus {
        NetworkStatus {
            name: name.to_owned(),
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
        }
    }

    /// A status reply carrying `networks`; every other field is noise here.
    fn status(networks: Vec<NetworkStatus>) -> NodeStatus {
        NodeStatus {
            endpoint_id: endpoint_id(0),
            mdns_enabled: false,
            active: true,
            identity: None,
            daemon_version: String::new(),
            networks,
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

    /// The base URL a test expects, parsed the way the source builds it.
    fn uri(url: &str) -> Uri {
        url.parse().expect("a test url")
    }

    #[test]
    fn an_active_peer_becomes_an_upstream_at_the_configured_port() {
        let reply = status(vec![network(
            "work",
            vec![peer(6, Some("b"), PeerState::Active)],
        )]);

        let upstreams = upstreams_from_status(&reply, None, 5001);

        assert_eq!(upstreams.len(), 1);
        assert_eq!(upstreams[0].name, "b");
        assert_eq!(
            upstreams[0].base,
            uri("http://[200::6]:5001"),
            "the address is bracketed so the port is unambiguous"
        );
    }

    #[test]
    fn idle_and_offline_peers_are_not_asked() {
        let reply = status(vec![network(
            "work",
            vec![
                peer(2, Some("active"), PeerState::Active),
                peer(3, Some("idle"), PeerState::Idle),
                peer(4, Some("offline"), PeerState::Offline),
            ],
        )]);

        let upstreams = upstreams_from_status(&reply, None, 5000);

        assert_eq!(upstreams.len(), 1, "{upstreams:?}");
        assert_eq!(upstreams[0].name, "active");
    }

    #[test]
    fn a_peer_without_a_hostname_is_named_by_its_short_id() {
        let unnamed = peer(7, None, PeerState::Active);
        let short = unnamed.endpoint_id.fmt_short().to_string();
        let reply = status(vec![network("work", vec![unnamed])]);

        let upstreams = upstreams_from_status(&reply, None, 5000);

        assert_eq!(upstreams.len(), 1);
        assert_eq!(upstreams[0].name, short);
        assert_eq!(
            upstreams[0].base,
            uri("http://[200::7]:5000"),
            "the name falls back, the address does not"
        );
    }

    #[test]
    fn the_mesh_filter_picks_one_network() {
        let reply = status(vec![
            network("work", vec![peer(2, Some("keeper"), PeerState::Active)]),
            network("home", vec![peer(3, Some("stranger"), PeerState::Active)]),
        ]);

        let upstreams = upstreams_from_status(&reply, Some("work"), 5000);

        let names: Vec<&str> = upstreams.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["keeper"]);

        let all = upstreams_from_status(&reply, None, 5000);
        assert_eq!(all.len(), 2, "no filter takes every network");
    }

    #[test]
    fn a_peer_in_two_networks_is_one_upstream() {
        let reply = status(vec![
            network("work", vec![peer(2, Some("b"), PeerState::Active)]),
            network("home", vec![peer(2, Some("b"), PeerState::Active)]),
        ]);

        let upstreams = upstreams_from_status(&reply, None, 5000);

        assert_eq!(upstreams.len(), 1, "{upstreams:?}");
        assert_eq!(upstreams[0].name, "b");
    }

    #[test]
    fn upstreams_are_sorted_by_name() {
        let reply = status(vec![network(
            "work",
            vec![
                peer(2, Some("c"), PeerState::Active),
                peer(3, Some("a"), PeerState::Active),
                peer(4, Some("d"), PeerState::Active),
                peer(5, Some("b"), PeerState::Active),
            ],
        )]);

        let upstreams = upstreams_from_status(&reply, None, 5000);

        let names: Vec<&str> = upstreams.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d"], "a stable fan-out order");
    }

    #[test]
    fn a_reply_with_no_networks_has_no_upstreams() {
        assert!(upstreams_from_status(&status(Vec::new()), None, 5000).is_empty());
    }
}
