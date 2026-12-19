//! Diagnostics for `Daemon`: `status`, `ping`,
//! `netcheck`, and connection-info helpers. Split out of `daemon/mod.rs`.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Instant;

use super::super::*;

/// How recent a failed reach must be to render a peer `Offline` in `irohif status`.
/// Older failures decay back to `Idle` (the optimistic default) so a peer that was
/// briefly unreachable doesn't stay flagged offline forever without a re-probe.
const STATUS_OFFLINE_WINDOW: Duration = Duration::from_secs(300);

/// Most probes one `irohif ping` sends.
const PING_MAX_COUNT: u32 = 100;
/// Longest wait between two probes of one `irohif ping`. With the count cap it
/// bounds how long one request can hold its IPC connection and the daemon task
/// serving it.
const PING_MAX_INTERVAL: Duration = Duration::from_secs(10);

/// How many probes a `irohif ping` sends and how far apart, after clamping what
/// the client asked for.
#[derive(Debug, PartialEq, Eq)]
struct PingPlan {
    count: u32,
    interval: Duration,
}

impl PingPlan {
    fn new(count: u32, interval_ms: u64) -> Self {
        Self {
            count: count.clamp(1, PING_MAX_COUNT),
            interval: Duration::from_millis(interval_ms).min(PING_MAX_INTERVAL),
        }
    }
}

const RTT_WINDOW: usize = 32;
const RTT_MIN_SAMPLES: usize = 8;
const HIGH_RTT_MS: f64 = 150.0;
const LOSS_WINDOW: Duration = Duration::from_secs(60);
const LOSS_MAX_SAMPLES: usize = 128;
const MIN_LOSS_SAMPLE_PACKETS: u64 = 100;
const DEGRADED_LOSS_PERCENT: u64 = 2;
const DEGRADED_QUEUE_BYTES: usize = 256 * 1024;
const CONGESTED_QUEUE_BYTES: usize = 1024 * 1024;

fn connection_quality(
    recent_packet_loss: bool,
    queued_bytes: usize,
) -> (ipc::ConnectionQuality, Option<ipc::ConnectionIssue>) {
    if queued_bytes >= CONGESTED_QUEUE_BYTES {
        return (
            ipc::ConnectionQuality::Congested,
            Some(ipc::ConnectionIssue::SendQueue),
        );
    }
    if queued_bytes >= DEGRADED_QUEUE_BYTES {
        return (
            ipc::ConnectionQuality::Degraded,
            Some(ipc::ConnectionIssue::SendQueue),
        );
    }
    if recent_packet_loss {
        return (
            ipc::ConnectionQuality::Degraded,
            Some(ipc::ConnectionIssue::PacketLoss),
        );
    }
    (ipc::ConnectionQuality::Good, None)
}

/// A steady high RTT is normal for a relayed or distant peer. Only a spike above
/// the peer's own baseline that also crosses the floor counts as degraded.
fn is_high_latency(rtt_ms: f64, above_baseline: bool) -> bool {
    above_baseline && rtt_ms >= HIGH_RTT_MS
}

/// Recent RTT samples for one peer, oldest first.
#[derive(Clone, Default)]
struct RttHistory {
    samples: VecDeque<f64>,
}

impl RttHistory {
    /// Records `rtt_ms` and reports whether it spikes above the earlier samples.
    fn observe(&mut self, rtt_ms: f64) -> bool {
        let high = self.is_spike(rtt_ms);
        if self.samples.len() == RTT_WINDOW {
            self.samples.pop_front();
        }
        self.samples.push_back(rtt_ms);
        high
    }

    /// Above the median by more than one standard deviation, once there is
    /// enough history to say.
    fn is_spike(&self, rtt_ms: f64) -> bool {
        self.samples.len() >= RTT_MIN_SAMPLES && rtt_ms > self.median() + self.std_dev()
    }

    fn median(&self) -> f64 {
        let mut sorted: Vec<f64> = self.samples.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        let mid = sorted.len() / 2;
        if sorted.len().is_multiple_of(2) {
            (sorted[mid - 1] + sorted[mid]) / 2.0
        } else {
            sorted[mid]
        }
    }

    fn std_dev(&self) -> f64 {
        let n = self.samples.len() as f64;
        let mean = self.samples.iter().sum::<f64>() / n;
        let variance = self.samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        variance.sqrt()
    }
}

/// Cumulative connection counters at one point in time.
#[derive(Clone, Copy)]
struct LossSample {
    at: Instant,
    sent: u64,
    lost: u64,
}

impl LossSample {
    /// Counters only grow on one connection; a drop means they were reset.
    fn follows(&self, earlier: &LossSample) -> bool {
        self.sent >= earlier.sent && self.lost >= earlier.lost
    }

    fn is_lossy_since(&self, baseline: &LossSample) -> bool {
        let sent = self.sent.saturating_sub(baseline.sent);
        let lost = self.lost.saturating_sub(baseline.lost);
        sent >= MIN_LOSS_SAMPLE_PACKETS
            && lost.saturating_mul(100) >= sent.saturating_mul(DEGRADED_LOSS_PERCENT)
    }
}

/// Loss samples for one peer connection, trimmed to about [`LOSS_WINDOW`].
#[derive(Clone)]
struct LossHistory {
    connection_id: usize,
    samples: VecDeque<LossSample>,
}

impl LossHistory {
    fn new(connection_id: usize) -> Self {
        Self {
            connection_id,
            samples: VecDeque::new(),
        }
    }

    /// Records `sample` and reports whether loss since the window's baseline
    /// crosses the degraded threshold.
    fn observe(&mut self, connection_id: usize, sample: LossSample) -> bool {
        let restarted = self.connection_id != connection_id
            || self
                .samples
                .back()
                .is_some_and(|last| !sample.follows(last));
        if restarted {
            self.connection_id = connection_id;
            self.samples.clear();
        }
        self.samples.push_back(sample);
        if self.samples.len() > LOSS_MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.trim(sample.at);
        self.samples
            .front()
            .is_some_and(|baseline| sample.is_lossy_since(baseline))
    }

    /// Keeps the newest sample at or before the cutoff as the baseline, unless
    /// it is so old that the rate would cover drops that already ended.
    fn trim(&mut self, now: Instant) {
        let cutoff = now.checked_sub(LOSS_WINDOW).unwrap_or(now);
        let stale = now.checked_sub(LOSS_WINDOW * 2);
        while self.samples.len() > 1
            && (self.samples[1].at <= cutoff
                || stale.is_some_and(|stale| self.samples[0].at < stale))
        {
            self.samples.pop_front();
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct ConnectionHistory {
    rtt: HashMap<EndpointId, RttHistory>,
    loss: HashMap<EndpointId, LossHistory>,
}

impl ConnectionHistory {
    fn observe(&mut self, peer: EndpointId, rtt_ms: f64) -> bool {
        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return false;
        }
        self.rtt.entry(peer).or_default().observe(rtt_ms)
    }

    fn observe_loss(
        &mut self,
        peer: EndpointId,
        connection_id: usize,
        sent: u64,
        lost: u64,
    ) -> bool {
        self.observe_loss_at(peer, connection_id, sent, lost, Instant::now())
    }

    fn observe_loss_at(
        &mut self,
        peer: EndpointId,
        connection_id: usize,
        sent: u64,
        lost: u64,
        at: Instant,
    ) -> bool {
        self.loss
            .entry(peer)
            .or_insert_with(|| LossHistory::new(connection_id))
            .observe(connection_id, LossSample { at, sent, lost })
    }
}

#[cfg(test)]
mod connection_history_tests {
    use super::*;

    #[test]
    fn compares_against_preceding_peer_samples() {
        let peer = SecretKey::generate().public();
        let other = SecretKey::generate().public();
        let mut history = ConnectionHistory::default();
        for i in 0..RTT_MIN_SAMPLES {
            assert!(!history.observe(peer, if i % 2 == 0 { 165.0 } else { 185.0 }));
            assert!(!history.observe(other, 300.0));
        }
        let mut above = history.clone();
        assert!(!history.observe(peer, 185.0));
        assert!(above.observe(peer, 186.0));
        assert!(!history.observe(other, 300.0));
    }

    #[test]
    fn ignores_invalid_samples_and_adapts_with_bounded_history() {
        let peer = SecretKey::generate().public();
        let mut history = ConnectionHistory::default();
        assert!(!history.observe(peer, f64::NAN));
        assert!(!history.observe(peer, f64::INFINITY));
        assert!(!history.observe(peer, -1.0));
        assert!(!history.rtt.contains_key(&peer));
        for _ in 0..RTT_WINDOW {
            assert!(!history.observe(peer, 175.0));
        }
        assert!(history.observe(peer, 225.0));
        for _ in 0..RTT_WINDOW {
            history.observe(peer, 225.0);
        }
        assert_eq!(history.rtt[&peer].samples.len(), RTT_WINDOW);
        assert!(!history.observe(peer, 225.0));
    }

    #[test]
    fn packet_loss_uses_a_recent_connection_scoped_window() {
        let peer = SecretKey::generate().public();
        let start = Instant::now();
        let mut history = ConnectionHistory::default();

        assert!(!history.observe_loss_at(peer, 1, 100, 20, start));
        assert!(history.observe_loss_at(peer, 1, 200, 22, start + Duration::from_secs(1)));
        assert!(!history.observe_loss_at(
            peer,
            1,
            1_200,
            22,
            start + LOSS_WINDOW + Duration::from_secs(1)
        ));
        assert!(!history.observe_loss_at(
            peer,
            2,
            100,
            50,
            start + LOSS_WINDOW + Duration::from_secs(2)
        ));
        for sent in 101..(101 + LOSS_MAX_SAMPLES as u64 * 2) {
            history.observe_loss_at(
                peer,
                2,
                sent,
                50,
                start + LOSS_WINDOW + Duration::from_secs(3),
            );
        }
        assert_eq!(history.loss[&peer].samples.len(), LOSS_MAX_SAMPLES);
    }

    #[test]
    fn packet_loss_ignores_a_stale_baseline() {
        let peer = SecretKey::generate().public();
        let start = Instant::now();
        let mut history = ConnectionHistory::default();

        assert!(!history.observe_loss_at(peer, 1, 100, 0, start));
        let later = start + LOSS_WINDOW * 10;
        assert!(!history.observe_loss_at(peer, 1, 1_100, 100, later));
        assert!(!history.observe_loss_at(peer, 1, 1_200, 100, later + Duration::from_secs(1)));
    }
}

#[cfg(test)]
mod connection_quality_tests {
    use super::*;

    #[test]
    fn reports_queue_pressure_before_other_signals() {
        assert_eq!(
            connection_quality(true, CONGESTED_QUEUE_BYTES),
            (
                ipc::ConnectionQuality::Congested,
                Some(ipc::ConnectionIssue::SendQueue)
            )
        );
        assert_eq!(
            connection_quality(false, DEGRADED_QUEUE_BYTES),
            (
                ipc::ConnectionQuality::Degraded,
                Some(ipc::ConnectionIssue::SendQueue)
            )
        );
    }

    #[test]
    fn reports_recent_packet_loss() {
        assert_eq!(
            connection_quality(true, 0),
            (
                ipc::ConnectionQuality::Degraded,
                Some(ipc::ConnectionIssue::PacketLoss)
            )
        );
    }

    #[test]
    fn high_latency_needs_a_spike_above_the_floor() {
        assert!(is_high_latency(HIGH_RTT_MS, true));
        assert!(!is_high_latency(HIGH_RTT_MS, false));
        assert!(!is_high_latency(HIGH_RTT_MS - 1.0, true));
    }
}

impl Daemon {
    /// Part of the embedding API (used by `irohif-mobile` and future embedders):
    /// snapshot the daemon's status (identity, networks, peers).
    pub fn status(&self) -> NodeStatus {
        let hostname_snapshot = self.registry.dns.hostname_table.try_read().ok();
        let my_id = self.transport.endpoint.id();
        let saved = config::load().unwrap_or_default();
        // Direct-connection networks are flagged in config; collect their names
        // so each NetworkStatus can be tagged `[direct]` in the CLI.
        let direct_names: HashSet<String> = saved
            .networks
            .iter()
            .filter(|n| n.direct)
            .map(|n| n.name.clone())
            .collect();
        let mut statuses: Vec<NetworkStatus> = self
            .registry
            .networks
            .iter()
            .map(|h| self.network_status(&h, my_id, hostname_snapshot.as_deref(), &direct_names))
            .collect();
        if let Ok(mut history) = self.connection_history.lock() {
            // A peer can belong to several networks. One status request still
            // contributes only one sample for that peer.
            let mut observed_rtt = HashMap::new();
            let mut observed_loss = HashMap::new();
            for peer in statuses.iter_mut().flat_map(|network| &mut network.peers) {
                let connection_id = self
                    .registry
                    .peers
                    .lookup_v6(&peer.ipv6)
                    .filter(|route| route.endpoint_id == peer.endpoint_id)
                    .map(|route| route.conn.stable_id());
                let Some(connection) = peer.connection.as_mut() else {
                    continue;
                };
                let mut high_latency = false;
                if let Some(ms) = connection.rtt_ms {
                    peer.rtt_high = *observed_rtt
                        .entry(peer.endpoint_id)
                        .or_insert_with(|| history.observe(peer.endpoint_id, ms));
                    high_latency = is_high_latency(ms, peer.rtt_high);
                }
                if let Some(connection_id) = connection_id {
                    let recent_loss = *observed_loss.entry(peer.endpoint_id).or_insert_with(|| {
                        history.observe_loss(
                            peer.endpoint_id,
                            connection_id,
                            connection.datagrams_tx,
                            connection.lost_packets,
                        )
                    });
                    if recent_loss
                        && connection.quality_issue != Some(ipc::ConnectionIssue::SendQueue)
                    {
                        connection.quality = ipc::ConnectionQuality::Degraded;
                        connection.quality_issue = Some(ipc::ConnectionIssue::PacketLoss);
                    }
                }
                if high_latency && connection.quality_issue.is_none() {
                    connection.quality = ipc::ConnectionQuality::Degraded;
                    connection.quality_issue = Some(ipc::ConnectionIssue::HighLatency);
                }
            }
        }
        // Persisted pending-join markers, minus any network that has since
        // become active (admitted while we were retrying in the background).
        let pending_networks: Vec<String> = saved
            .pending_joins
            .iter()
            .filter(|p| !self.registry.networks.contains_key(&p.network_key))
            .map(|p| p.name.clone().unwrap_or_else(|| p.network_key.clone()))
            .collect();
        // Saved networks the daemon has not registered: a restore that has not
        // landed. Reported from here rather than read from config by the CLI,
        // which resolves the *calling user's* config directory and so finds an
        // empty one wherever the daemon's is root-owned, turning every failed
        // restore into a network that simply is not mentioned.
        let mut inactive_networks: Vec<InactiveNetwork> = saved
            .networks
            .iter()
            .filter(|n| !self.registry.networks.contains_key(&n.name))
            .map(|n| InactiveNetwork {
                name: n.name.clone(),
                reason: self
                    .registry
                    .restore_errors
                    .get(&n.name)
                    .map(|e| e.value().clone()),
                saved: Some(saved_network_status(n, my_id)),
            })
            .collect();

        for error in self.registry.restore_errors.iter() {
            if !self.registry.networks.contains_key(error.key())
                && !inactive_networks
                    .iter()
                    .any(|network| network.name == *error.key())
            {
                inactive_networks.push(InactiveNetwork {
                    name: error.key().clone(),
                    reason: Some(error.value().clone()),
                    saved: None,
                });
            }
        }

        statuses.sort_by_key(|n| config::network_sort_key(n.created_at, &n.name));
        inactive_networks.sort_by_key(|n| {
            config::network_sort_key(n.saved.as_ref().and_then(|s| s.created_at), &n.name)
        });
        let network_groups = config::effective_network_groups(&saved);

        NodeStatus {
            endpoint_id: self.transport.endpoint.id(),
            mdns_enabled: self.mdns.enabled(),
            active: self.active.load(Ordering::SeqCst),
            identity: Some(self.registry.own_identity()),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            networks: statuses,
            packets_rx: self.transport.stats.packets_rx.get(),
            packets_tx: self.transport.stats.packets_tx.get(),
            bytes_rx: self.transport.stats.bytes_rx.get(),
            bytes_tx: self.transport.stats.bytes_tx.get(),
            pending_files: self.files.pending_files.lock().unwrap().len(),
            pending_connects: self.connect.pending_connects.len(),
            connection_errors: {
                let mut errors: Vec<_> = self
                    .connect
                    .connection_errors
                    .iter()
                    .map(|entry| ipc::ConnectionErrorInfo {
                        peer: *entry.key(),
                        message: entry.value().clone(),
                    })
                    .collect();
                errors.sort_by_key(|error| error.peer);
                errors
            },
            pending_networks,
            inactive_networks,
            // Only the neighbours you could still link up with: peers already on
            // one of our networks are visible in the network list, not here.
            lan_peers: self
                .lan_peer_infos()
                .into_iter()
                .filter(|p| p.shared_network.is_none())
                .collect(),
            network_groups,
        }
    }

    /// Build one network's `NetworkStatus` for `irohif status`. The peer list comes
    /// from the *roster* (every known member, not just live connections) so
    /// offline peers still show (Tailscale-style) with `connection: None`.
    fn network_status(
        &self,
        h: &NetworkHandle,
        my_id: EndpointId,
        hostname_snapshot: Option<&HashMap<String, HashMap<String, dns::HostnameEntry>>>,
        direct_names: &HashSet<String>,
    ) -> NetworkStatus {
        // A declarative network is its own role: the file is the roster, so
        // there is no coordinator to be and no member to become. Checked before
        // `direct`, since a static mesh is never a `irohif connect` link.
        let static_roster = h.has_static_roster();
        let role = if static_roster {
            NetworkRole::Static
        } else if direct_names.contains(&h.name) {
            NetworkRole::Direct
        } else {
            h.role.clone()
        };
        // No join code either: a static network is joined by naming it in the
        // declarative file, and its id signs nothing. Reporting one would print
        // a `join <key>` line that no `irohif join` can redeem.
        let network_key = (!static_roster).then(|| h.network_key.to_string());
        // The admission mode belongs to a coordinator. A static roster admits
        // everyone already in it, so there is nobody deciding it and nothing to
        // report.
        let reported_mode = |mode: Option<GroupMode>| if static_roster { None } else { mode };
        // Node-local aliases (display-only) come straight from config; status is
        // not a hot path, so a per-network read is fine.
        let net_cfg = config::load_network(&h.name).ok().flatten();
        let aliases = net_cfg
            .as_ref()
            .map(|n| n.aliases.clone())
            .unwrap_or_default();
        let ephemeral_ttl_secs = net_cfg.as_ref().and_then(|n| n.ephemeral_ttl_secs);
        let group = net_cfg.as_ref().and_then(|n| n.group.clone());
        let created_at = net_cfg.as_ref().and_then(|n| n.created_at);
        // Resolve a mesh address back to its `.iroh` hostname via the DNS snapshot,
        // matching on the address derived from the member's identity.
        let lookup_hostname = |id: EndpointId| {
            let v6 = derive_ipv6(&id);
            hostname_snapshot.and_then(|table| {
                table.get(&h.name).and_then(|hosts| {
                    hosts
                        .iter()
                        .find(|(_, v)| **v == v6)
                        .map(|(k, _)| k.clone())
                })
            })
        };

        let (members, member_count, pending_suggestions, pending_requests, mode) = {
            let s = match h.state.read() {
                Ok(s) => s,
                Err(_) => {
                    return NetworkStatus {
                        name: h.name.clone(),
                        role,
                        mode: reported_mode(
                            net_cfg
                                .as_ref()
                                .and_then(|n| n.network_secret_key.as_ref().map(|_| n.group_mode)),
                        ),
                        my_ipv6: derive_ipv6(&my_id),
                        my_hostname: None,
                        network_key,
                        member_count: 0,
                        peers: vec![],
                        pending_suggestions: 0,
                        pending_requests: 0,
                        aliases,
                        ephemeral_ttl_secs,
                        my_exit_node: None,
                        exit_offering: false,
                        incompatible: h.incompatible.clone(),
                        group,
                        created_at,
                    };
                }
            };
            let roster = s.roster();
            let count = roster.len();
            (
                roster,
                count,
                s.pending_suggestions.len(),
                s.pending.values().filter(|request| !request.denied).count(),
                reported_mode(s.network_secret_key.as_ref().map(|_| s.mode)),
            )
        };
        // Index live connections by endpoint id for a fast lookup.
        let connected: HashMap<EndpointId, Connection> = self
            .registry
            .peers
            .peers_for_network_with_conn(&h.name)
            .into_iter()
            .map(|(eid, _, conn)| (eid, conn))
            .collect();
        // Our own user identity: the cert's user id on a paired device, else our
        // own endpoint id (mirrors the `try_auto_accept_file` "own device" rule).
        let own_user = self.registry.own_identity();
        // The exit peer we route internet traffic through (`irohif exit-node use`),
        // matched the way the roster keys members: by device id, or by the user
        // identity a paired multi-device peer is stored under.
        let exit_id = net_cfg
            .as_ref()
            .and_then(|n| n.exit_node_use.as_ref())
            .and_then(|stored| stored.parse::<EndpointId>().ok());
        let is_my_exit = |m: &Member| exit_id.is_some_and(|id| m.matches_identity(id));
        let peers = members
            .iter()
            .filter(|m| m.identity != my_id)
            .map(|m| {
                let hostname = m.hostname.clone().or_else(|| lookup_hostname(m.identity));
                let connection = connected
                    .get(&m.identity)
                    .map(|conn| self.gather_conn_info(conn));
                // The signed roster keeps this binding even when the peer has no
                // connection. The connection-time device map may be empty here.
                let user_id = m.user_identity.unwrap_or(m.identity);
                let user_identity = (user_id != m.identity).then_some(user_id);
                PeerStatus {
                    endpoint_id: m.identity,
                    ipv6: derive_ipv6(&m.identity),
                    hostname,
                    user_identity,
                    is_own_device: user_id == own_user,
                    // Only meaningful for a peer with no live connection: a dial hit
                    // the mesh-version ALPN gate. A connected peer is same-version by
                    // definition, and `add` clears the flag on connect anyway.
                    incompatible: connection.is_none()
                        && self.registry.peers.is_incompatible(&m.identity),
                    // Three-state liveness: a live connection is Active; otherwise a
                    // recently-failed reach (or an incompatible version) is Offline;
                    // anything else is Idle (a roster member we just have no live link
                    // to). A fresh boot with no dial attempts shows every peer Idle.
                    state: if connection.is_some() {
                        PeerState::Active
                    } else if self.registry.peers.is_incompatible(&m.identity)
                        || self
                            .registry
                            .reachability
                            .is_offline(&m.identity, STATUS_OFFLINE_WINDOW)
                    {
                        PeerState::Offline
                    } else {
                        PeerState::Idle
                    },
                    connection,
                    rtt_high: false,
                    exit_node: m.exit_node,
                    exit_in_use: is_my_exit(m),
                    is_coordinator: m.is_coordinator,
                }
            })
            .collect();
        // The same peer as a display string for the network header: its hostname if
        // the roster knows it, else a short id, else the raw stored value (which is
        // all we have if it names nobody in the roster).
        let my_exit_node = net_cfg
            .as_ref()
            .and_then(|n| n.exit_node_use.clone())
            .map(|stored| match members.iter().find(|m| is_my_exit(m)) {
                Some(m) => m
                    .hostname
                    .clone()
                    .or_else(|| lookup_hostname(m.identity))
                    .unwrap_or_else(|| m.identity.fmt_short().to_string()),
                None => stored,
            });
        NetworkStatus {
            name: h.name.clone(),
            role,
            mode,
            my_ipv6: derive_ipv6(&self.transport.identity.local_identity()),
            my_hostname: lookup_hostname(self.transport.identity.local_identity()),
            network_key,
            member_count,
            peers,
            pending_suggestions,
            pending_requests,
            aliases,
            ephemeral_ttl_secs,
            my_exit_node,
            // A non-empty allow-list is exactly what makes this node an exit node.
            exit_offering: net_cfg.as_ref().is_some_and(|n| !n.exit_allow.is_empty()),
            // Registered from the signed blob alone because the network's record
            // advertises a mesh version this build does not speak. Every dial on
            // it fails the ALPN gate, so the network is present but carries no
            // traffic, and status has to say so rather than render it healthy.
            incompatible: h.incompatible.clone(),
            group,
            created_at,
        }
    }

    pub(crate) fn gather_conn_info(
        &self,
        conn: &iroh::endpoint::Connection,
    ) -> ipc::ConnectionInfo {
        let paths = conn.paths();
        // Classify every path, then pick which one to report. iroh only marks a
        // path `is_selected()` once its path-selector has promoted a winner;
        // during establishment, holepunch, or migration no path is selected even
        // though the connection is live and carrying traffic. Reporting only the
        // selected path then renders a working connection as `?`. `choose_path`
        // falls back to the best available (Direct > Relay > Tor) so a live
        // connection always reports a concrete path.
        let classes: Vec<(ipc::ConnType, bool)> = paths
            .iter()
            .map(|p| {
                let addr = p.remote_addr();
                let ct = if addr.is_relay() {
                    ipc::ConnType::Relay
                } else if addr.is_custom() {
                    ipc::ConnType::Tor
                } else {
                    ipc::ConnType::Direct
                };
                (ct, p.is_selected())
            })
            .collect();

        let (conn_type, remote_addr, rtt_ms) = match choose_path_index(&classes)
            .and_then(|idx| paths.iter().nth(idx).map(|p| (idx, p)))
        {
            Some((idx, path)) => {
                let rtt = path.rtt().as_secs_f64() * 1000.0;
                (
                    classes[idx].0.clone(),
                    Some(path.remote_addr().to_string()),
                    Some(rtt),
                )
            }
            None => (ipc::ConnType::Unknown, None, None),
        };

        let stats = conn.stats();
        let queued_bytes = self.registry.peers.queued_bytes(conn);
        let (quality, quality_issue) = connection_quality(false, queued_bytes);
        ipc::ConnectionInfo {
            conn_type,
            remote_addr,
            rtt_ms,
            bytes_tx: stats.udp_tx.bytes,
            bytes_rx: stats.udp_rx.bytes,
            datagrams_tx: stats.udp_tx.datagrams,
            datagrams_rx: stats.udp_rx.datagrams,
            lost_packets: stats.lost_packets,
            quality,
            quality_issue,
        }
    }

    // -----------------------------------------------------------------------
    // Diagnostics (irohif ping / irohif netcheck)
    // -----------------------------------------------------------------------

    /// Resolve a `irohif ping` peer argument (hostname / mesh IPv6 / short id /
    /// `self`) to its mesh IPv6 plus a display name. Mirrors `resolve_peer_name`
    /// but returns the address (so `lookup_v6` can yield a live connection).
    pub(crate) async fn resolve_peer_ip(&self, name: &str) -> Option<(Ipv6Addr, String)> {
        let id = self.resolve_peer_name(name).await?;
        for entry in self.registry.networks.iter() {
            let state = entry.value().state.read().unwrap();
            if let Some(m) = state.group.members.get(&id) {
                let display = m
                    .hostname
                    .clone()
                    .unwrap_or_else(|| id.fmt_short().to_string());
                return Some((derive_ipv6(&m.identity), display));
            }
        }
        None
    }

    /// Wake an idle peer so a caller can tell, before committing to a transfer,
    /// whether it is actually reachable. Returns true when a live mesh link
    /// exists once this returns.
    ///
    /// On an on-demand node every link self-closes after the idle timeout, so a
    /// perfectly reachable peer holds no connection and reports `Idle`. This
    /// dials it (which also stamps reachability, flipping the peer to `Offline`
    /// in `status` when the dial fails) and leaves the link up, so the file
    /// offer's own `FILES_ALPN` dial lands on an already-awake device.
    ///
    /// Part of the embedding API (used by `irohif-mobile`'s share picker).
    pub async fn wake_peer(&self, peer: &str) -> bool {
        let Some(id) = self.resolve_peer_flexible(peer).await else {
            return false;
        };
        // A live link already exists (the peer table only holds connected peers).
        if self.registry.peers.ipv6_for_id(&id).is_some() {
            return true;
        }
        let Some(ip) = self.member_ipv6(&id) else {
            return false;
        };
        self.dial_ip(ip).await
    }

    /// Dial the peer at `ip` on demand; `dial_target` stamps reachability.
    async fn dial_ip(&self, ip: Ipv6Addr) -> bool {
        match self.registry.resolve_route(IpAddr::V6(ip)) {
            Some(target) => self.registry.dial_target(&target).await,
            None => false,
        }
    }

    /// The peer's mesh IPv6, for peers with no live connection (where
    /// `PeerTable::ipv6_for_id` has nothing). Derived from the identity, so the
    /// roster only has to confirm the peer is a member somewhere.
    fn member_ipv6(&self, id: &EndpointId) -> Option<Ipv6Addr> {
        for entry in self.registry.networks.iter() {
            let state = entry.value().state.read().unwrap();
            if state.group.members.is_member(id) {
                return Some(derive_ipv6(id));
            }
        }
        None
    }

    /// Active liveness probe: send `count` `Ping` control messages over the
    /// peer's live mesh connection and time each `Pong` reply.
    pub(crate) async fn ping(&self, peer: &str, count: u32, interval_ms: u64) -> IpcMessage {
        let Some((ip, display)) = self.resolve_peer_ip(peer).await else {
            return ipc_err(format!("unknown peer '{peer}'"));
        };
        let route = match self.registry.peers.lookup_v6(&ip) {
            Some(r) => r,
            None => {
                // No live link (an on-demand idle peer holds none): dial it on
                // demand so ping works like a reach probe, then re-look up.
                // `dial_target` stamps reachability, so a failure here also flips
                // the peer's status to offline.
                if !self.dial_ip(ip).await {
                    return ipc_err(format!("{display} is unreachable (no answer at {ip})"));
                }
                let Some(r) = self.registry.peers.lookup_v6(&ip) else {
                    return ipc_err(format!("{display}: dialed but no route to {ip}"));
                };
                r
            }
        };
        let network = route.network.to_string();
        drop(route);
        let plan = PingPlan::new(count, interval_ms);
        let run = super::ping::run_probes(
            plan.count,
            plan.interval,
            self.protocol_router.pending_pongs(),
            || self.registry.peers.lookup_v6(&ip).map(|route| route.conn),
        )
        .await;
        // Keep the old end-of-run fields for older clients, but new clients
        // label each probe exclusively from its own selected-path observation.
        let info = self
            .registry
            .peers
            .lookup_v6(&ip)
            .map(|route| self.gather_conn_info(&route.conn));
        IpcMessage::PingResponse {
            peer_name: display,
            conn_type: info
                .as_ref()
                .map_or(ipc::ConnType::Unknown, |info| info.conn_type.clone()),
            remote_addr: info.and_then(|info| info.remote_addr),
            network,
            probes: run.probes,
            probe_details: run.details,
        }
    }

    /// Local endpoint diagnostics: bound port, home relay, reachability.
    pub(crate) async fn netcheck(&self) -> IpcMessage {
        use iroh::Watcher as _;

        let bound = self.transport.endpoint.bound_sockets();
        let bound_port = bound.first().map(|a| a.port()).unwrap_or(0);
        let port_is_fixed = bound_port == transport::IROHIF_LISTEN_PORT;

        // The endpoint runs net reports continuously; the first may still be in
        // flight, so wait briefly for an initialized report, then fall back to
        // whatever the watcher currently holds.
        let report = {
            let mut w = self.transport.endpoint.net_report();
            match tokio::time::timeout(Duration::from_secs(3), w.initialized()).await {
                Ok(r) => Some(r),
                Err(_) => w.get(),
            }
        };

        let mut home_relay = None;
        let mut relay_latency_ms = None;
        let mut public_ipv4 = None;
        let mut public_ipv6 = None;
        let mut udp = false;

        if let Some(r) = report {
            udp = r.has_udp();
            public_ipv4 = r.global_v4.map(|a| a.to_string());
            public_ipv6 = r.global_v6.map(|a| a.to_string());
            if let Some(pref) = r.preferred_relay.clone() {
                home_relay = Some(pref.to_string());
                // Lowest measured latency to the preferred relay across probes.
                relay_latency_ms = r
                    .relay_latency
                    .iter()
                    .filter(|(_, url, _)| **url == pref)
                    .map(|(_, _, d)| d.as_secs_f64() * 1000.0)
                    .fold(None, |acc: Option<f64>, v| {
                        Some(acc.map_or(v, |a| a.min(v)))
                    });
            }
        }

        // Fall back to the connection-status watcher for the relay URL if the net
        // report has not surfaced a preferred relay yet.
        if home_relay.is_none() {
            let status = self.transport.endpoint.home_relay_status().get();
            home_relay = status.first().map(|s| s.url().to_string());
        }

        IpcMessage::NetcheckResponse {
            bound_port,
            port_is_fixed,
            home_relay,
            relay_latency_ms,
            public_ipv4,
            public_ipv6,
            udp,
        }
    }
}

/// Project a saved but unregistered network into the `NetworkStatus` shape, so
/// `irohif status` can draw the group from disk while the restore is still dialling
/// its coordinator.
///
/// Restoring a membership needs the network's signed pkarr record, and that can
/// take a minute of backoff after a reboot (`restore_member_network`). Until it
/// lands the network is not in the registry, and status used to render it as a
/// bare name over one line of apology: no address, no members, no join code,
/// even though the config on disk holds all three. The projection is the
/// `members` list as last saved, which is deliberately lossy compared with the
/// signed blob, so nothing here is presented as live: every peer carries no
/// connection and reads `Offline`, and pairing is left unresolved (the
/// device/user map is filled by applying a verified roster, which has not
/// happened yet).
pub(crate) fn saved_network_status(
    net: &config::NetworkConfig,
    my_id: EndpointId,
) -> NetworkStatus {
    // Same order the registered path decides in: a `irohif connect` link is
    // `direct` whatever else it is, then holding the network secret key is what
    // makes this node the coordinator.
    let role = if net.direct {
        NetworkRole::Direct
    } else if net.network_secret_key.is_some() {
        NetworkRole::Coordinator
    } else {
        NetworkRole::Member
    };
    let peers = net
        .members
        .iter()
        .filter(|m| m.identity != my_id)
        .map(|m| PeerStatus {
            endpoint_id: m.identity,
            ipv6: derive_ipv6(&m.identity),
            hostname: m.hostname.clone(),
            user_identity: None,
            is_own_device: false,
            incompatible: false,
            connection: None,
            rtt_high: false,
            // Not `Idle`: idle means "no link, but nothing says it failed", which
            // is the optimistic default for a *registered* network. Nothing on
            // this one is reachable at all until the restore lands.
            state: PeerState::Offline,
            exit_node: false,
            exit_in_use: false,
            is_coordinator: m.is_coordinator,
        })
        .collect();
    NetworkStatus {
        name: net.name.clone(),
        role,
        mode: net.network_secret_key.as_ref().map(|_| net.group_mode),
        my_ipv6: derive_ipv6(&my_id),
        my_hostname: net.my_hostname.clone(),
        network_key: net.network_public_key.map(|k| k.to_string()),
        member_count: net.members.len(),
        peers,
        pending_suggestions: 0,
        pending_requests: 0,
        aliases: net.aliases.clone(),
        ephemeral_ttl_secs: net.ephemeral_ttl_secs,
        my_exit_node: None,
        exit_offering: false,
        incompatible: None,
        group: net.group.clone(),
        created_at: net.created_at,
    }
}

#[cfg(test)]
mod ping_tests {
    use super::*;

    /// A client cannot ask for a ping that sleeps without bound between probes.
    #[test]
    fn ping_plan_clamps_count_and_interval() {
        assert_eq!(
            PingPlan::new(5, 250),
            PingPlan {
                count: 5,
                interval: Duration::from_millis(250),
            }
        );
        assert_eq!(
            PingPlan::new(u32::MAX, u64::MAX),
            PingPlan {
                count: PING_MAX_COUNT,
                interval: PING_MAX_INTERVAL,
            }
        );
        assert_eq!(PingPlan::new(0, 0).count, 1);
    }
}

#[cfg(test)]
mod saved_network_tests {
    use super::*;

    fn member(id: EndpointId, host: &str, coordinator: bool) -> config::MemberEntry {
        config::MemberEntry {
            identity: id,
            is_coordinator: coordinator,
            hostname: Some(host.to_string()),
        }
    }

    /// The roster on disk is the whole point of the projection: a group the
    /// daemon has not registered yet still knows who is on it, and every one of
    /// them is unreachable until the restore lands.
    #[test]
    fn projects_the_saved_roster_with_every_peer_offline() {
        let me = iroh::SecretKey::generate().public();
        let them = iroh::SecretKey::generate().public();
        let cfg = config::NetworkConfig {
            name: "homelab".to_string(),
            my_hostname: Some("laptop".to_string()),
            members: vec![member(me, "laptop", false), member(them, "desktop", true)],
            ..Default::default()
        };

        let status = saved_network_status(&cfg, me);

        assert_eq!(status.name, "homelab");
        assert_eq!(status.mode, None);
        assert_eq!(status.my_ipv6, derive_ipv6(&me));
        // Self is not a peer of itself.
        assert_eq!(status.peers.len(), 1);
        let peer = &status.peers[0];
        assert_eq!(peer.endpoint_id, them);
        assert_eq!(peer.hostname.as_deref(), Some("desktop"));
        assert_eq!(peer.ipv6, derive_ipv6(&them));
        assert!(peer.connection.is_none());
        assert!(peer.state.is_offline());
    }

    /// Holding the network secret key is what makes this node the coordinator,
    /// and the header says so before any coordinator has been reached.
    #[test]
    fn a_key_holder_projects_as_the_coordinator() {
        let me = iroh::SecretKey::generate().public();
        let cfg = config::NetworkConfig {
            name: "homelab".to_string(),
            group_mode: GroupMode::Open,
            network_secret_key: Some(iroh::SecretKey::generate()),
            ..Default::default()
        };
        let status = saved_network_status(&cfg, me);
        assert!(status.role.is_coordinator());
        assert_eq!(status.mode, Some(GroupMode::Open));
    }

    /// A `irohif connect` link is tagged `direct` wherever it renders, including
    /// here, so its (non-shareable) room id stays suppressed.
    #[test]
    fn a_direct_link_projects_as_direct() {
        let me = iroh::SecretKey::generate().public();
        let cfg = config::NetworkConfig {
            name: "peer".to_string(),
            direct: true,
            network_secret_key: Some(iroh::SecretKey::generate()),
            ..Default::default()
        };
        assert!(saved_network_status(&cfg, me).role.is_direct());
    }
}
