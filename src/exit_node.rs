//! Exit nodes: the runtime policy consulted on the data path, and the kernel state
//! (forwarding, NAT, policy routing) that a gateway and its clients need.
//!
//! The irohif daemon's own firewall is entirely userspace (peer -> daemon -> TUN), but an
//! exit node is a kernel job on both ends. On the **gateway**, once the daemon
//! writes a client's packet to the TUN with a public destination the kernel has to
//! route it out the uplink, which needs IP forwarding plus a NAT masquerade so
//! replies come back ([`ExitServer::apply_os`] -> [`enable`] / [`disable`]). On the
//! **client**, a full tunnel means every route decision changes, including for the
//! node's own iroh transport ([`install_client_routing`]).
//!
//! **Offering** an exit node works on Linux (nftables), macOS and FreeBSD (pf).
//! **Using** one works on Linux and macOS. Both rest on keeping iroh's own sockets
//! out of the tunnel they are carrying ([`configure_socket`]): Linux marks them
//! (`SO_MARK`) and policy-routes the mark around the tunnel; macOS pins them to the
//! physical default-route interface (`IP_BOUND_IF`), which bypasses the routing
//! table altogether. FreeBSD has no equivalent we can reach through iroh yet.
//!
//! The per-network allow decision ([`ExitServer`]) and the client's selection
//! ([`ExitClient`]) are plain userspace state, live on every platform, and are
//! bundled for the data path as [`ExitContext`].

use crate::membership::ExitFamilies;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "macos")]
use std::num::NonZeroU32;
use std::sync::Arc;
// The gateway's Tor state (Linux) and the macOS statics below hold one.
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use anyhow::{Context as _, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use iroh::EndpointId;
use iroh::endpoint::{ConfigureSocket, SocketTarget};
use smol_str::SmolStr;
use socket2::{Domain, SockRef};

mod dns;
pub mod ipv4;
mod policy;
#[cfg(test)]
use dns::PUBLIC_FALLBACK_DNS_V6;
pub use policy::is_transitable;

/// Linux fwmark set on iroh's own sockets (via the forked
/// `Endpoint::builder().configure_socket`) and on the replies of any connection that
/// arrived from outside the tunnel. A matching `ip rule` sends marked packets to
/// the main routing table, so both bypass the client's full-tunnel default route
/// (the standard WireGuard/Tailscale loop prevention). Arbitrary non-zero value.
pub const SOCKET_MARK: u32 = 0x7261; // "ra"

/// Whether this host's default route currently points into the TUN, i.e. we are
/// using an exit node.
///
/// Read by the socket hook below on every (re)bind of an iroh socket. Linux does not
/// need it (the fwmark is set unconditionally and simply has no matching `ip rule`
/// when no exit is in use), but macOS does: there the hook pins the socket to the
/// default-route interface, which would otherwise make peers reachable only over a
/// *non-default* interface (a second NIC) unreachable. So we pin only while a full
/// tunnel is actually up, and force a rebind when this flips.
static FULL_TUNNEL: AtomicBool = AtomicBool::new(false);

/// Update the full-tunnel state. Both families are captured while selected.
/// The caller rebinds transport sockets when this returns true.
pub fn set_full_tunnel(on: bool) -> bool {
    FULL_TUNNEL.swap(on, Ordering::AcqRel) != on
}

/// Whether system DNS should route every name through the exit tunnel.
pub fn full_tunnel_active() -> bool {
    FULL_TUNNEL.load(Ordering::Acquire)
}

/// The configurator iroh runs on every socket it opens (both underlay UDP sockets
/// and the relay's TCP connection), before bind/connect and again on every rebind.
///
/// It keeps iroh's own traffic off the full-tunnel default route. Without it the
/// transport is routed into the tunnel it is carrying, and the mesh connection that
/// the exit node is reached over dies the moment the exit node is selected.
///
/// The two platforms get there differently. Linux marks the socket and policy-routes
/// the mark around the tunnel. macOS has no fwmark, so we pin the socket to the
/// default-route interface instead (`IP_BOUND_IF`), which makes it ignore the routing
/// table altogether. That is what Tailscale does on darwin, and it is also why the
/// configurator must re-run on rebind: the right interface changes when the default
/// route does (wifi to ethernet), and a stale pin would strand the transport on a
/// dead interface.
pub struct LoopPrevention;

impl LoopPrevention {
    /// The hook for `Endpoint::builder().configure_socket`.
    pub(crate) fn hook() -> ConfigureSocket {
        Arc::new(|socket, target| {
            let (SocketTarget::UdpBind(addr) | SocketTarget::RelayConnect(addr)) = target;
            LoopPrevention.configure(SockRef::from(&socket), Domain::for_address(addr))
        })
    }

    pub(crate) fn configure(&self, sock: SockRef<'_>, domain: Domain) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let _ = domain;
            // SO_MARK needs CAP_NET_ADMIN, which an unprivileged process (tests,
            // embedders) does not have. That is fine to skip rather than fail the
            // bind: such a process cannot install the policy routing that consumes
            // the mark either, so there is no tunnel its transport could leak into.
            if let Err(e) = sock.set_mark(SOCKET_MARK)
                && e.raw_os_error() != Some(libc::EPERM)
            {
                return Err(e);
            }
        }
        #[cfg(target_os = "macos")]
        bind_outside_tunnel(&sock, domain)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (&sock, domain);
        Ok(())
    }
}

/// The physical default-route interface per family, snapshotted by
/// [`capture_physical_defaults`] before the tunnel routes go in.
#[cfg(target_os = "macos")]
static PHYSICAL_DEFAULTS: Mutex<Option<(Option<String>, Option<String>)>> = Mutex::new(None);

/// Record which interface each family's default route leaves by, to pin iroh's
/// sockets to for as long as the full tunnel is up.
///
/// Must run **before** the tunnel's split defaults are installed, because once they
/// are, the answer is the tunnel: a host with no IPv6 default route (common) has
/// `route get -inet6 default` resolve to the TUN as soon as `::/1` points there, and
/// pinning iroh to that puts its transport inside the tunnel it is carrying. A
/// family with no physical default of its own falls back to the other family's
/// interface, which is the physical NIC either way; that leaves such a socket
/// exactly as (un)usable as it was before the tunnel, instead of looping.
#[cfg(target_os = "macos")]
pub fn capture_physical_defaults() {
    let v4 = default_interface("-inet").and_then(usable_pin_iface);
    let v6 = default_interface("-inet6").and_then(usable_pin_iface);
    let (v4, v6) = (v4.clone().or_else(|| v6.clone()), v6.or(v4));
    tracing::debug!(
        ?v4,
        ?v6,
        "captured physical default interfaces for the socket pin"
    );
    *PHYSICAL_DEFAULTS.lock().unwrap() = Some((v4, v6));
}

/// Drop the snapshot when the full tunnel comes down.
#[cfg(target_os = "macos")]
pub fn clear_physical_defaults() {
    *PHYSICAL_DEFAULTS.lock().unwrap() = None;
}

/// Rejects a tunnel interface as a pin target: pinning iroh's socket to the TUN
/// routes its transport into the tunnel it is carrying, which blackholes the very
/// connection the exit node is reached over. Unpinned is strictly better.
#[cfg(target_os = "macos")]
fn usable_pin_iface(name: String) -> Option<String> {
    (!is_tunnel_iface(&name)).then_some(name)
}

/// Pins a socket to the physical default-route interface, so its egress ignores the
/// routing table (and therefore the tunnel's default route).
///
/// Only while a full tunnel is up: see [`FULL_TUNNEL`]. Uses the snapshot taken
/// before the tunnel routes went in, never a live lookup, which by then resolves to
/// the tunnel. A family with no interface to pin to is left unpinned.
#[cfg(target_os = "macos")]
fn bind_outside_tunnel(sock: &SockRef<'_>, domain: Domain) -> std::io::Result<()> {
    if !FULL_TUNNEL.load(Ordering::Acquire) {
        return Ok(());
    }
    let v6 = domain == Domain::IPV6;

    let snapshot = PHYSICAL_DEFAULTS.lock().unwrap().clone();
    let name = match snapshot {
        Some((v4_if, v6_if)) => {
            if v6 {
                v6_if
            } else {
                v4_if
            }
        }
        // No snapshot (the tunnel flag flipped without one): fall back to a live
        // lookup, still refusing to pin to a tunnel.
        None => default_interface(if v6 { "-inet6" } else { "-inet" }).and_then(usable_pin_iface),
    };
    let Some(index) = name.and_then(|name| if_index(&name)) else {
        return Ok(());
    };
    if v6 {
        sock.bind_device_by_index_v6(Some(index))
    } else {
        sock.bind_device_by_index_v4(Some(index))
    }
}

/// Resolves an interface name to its kernel index.
#[cfg(target_os = "macos")]
fn if_index(name: &str) -> Option<NonZeroU32> {
    let cname = std::ffi::CString::new(name).ok()?;
    // SAFETY: `cname` is a valid NUL-terminated C string for the duration of the call.
    NonZeroU32::new(unsafe { libc::if_nametoindex(cname.as_ptr()) })
}

/// The physical default-route gateway for one family, for host routes that must
/// bypass the full tunnel. `None` when that family has no default route, which is
/// the ordinary state of a Mac with no native IPv6.
#[cfg(target_os = "macos")]
fn default_gateway(family: &str) -> Option<String> {
    pf::physical_default_route(family).map(|route| route.gateway)
}

/// Host routes installed to keep iroh's own underlay traffic off the full tunnel,
/// tracked so teardown can remove exactly what it added.
#[cfg(target_os = "macos")]
static EXCLUDED_IPS: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());

/// Route each underlay IP straight out the physical gateway so iroh's own traffic
/// is not swallowed by the full tunnel it is carrying. A `/32` or `/128` host route
/// beats the `0/1`+`128/1` (or `::/1`+`8000::/1`) split default, so it bypasses the
/// TUN. Idempotent.
///
/// This, not the socket pin, is what actually keeps the transport alive. The pin
/// only takes effect when iroh rebinds its sockets, and `Endpoint::network_change`
/// merely asks the network monitor to re-evaluate: it rebinds only if the monitor
/// decides the change was *major*, which a route-only change is not. So a live
/// socket keeps using the routing table, and anything without a host route here
/// goes into the tunnel and disappears.
///
/// Applies to the relay servers (resolved while DNS is still split) and to the exit
/// peer's own direct addresses. Both families: an IPv6-only node's tunnel is IPv6,
/// so IPv6 underlay paths are exactly the ones it would otherwise swallow, and the
/// address a peer is reachable at is not something we get to choose.
///
/// Per family, and best-effort per address: a host with no default route in one
/// family simply has nothing to route around, and the addresses in the other
/// family still get their exclusion.
#[cfg(target_os = "macos")]
pub fn exclude_from_tunnel(ips: &[IpAddr]) {
    let mut excluded = EXCLUDED_IPS.lock().unwrap();
    let mut added = 0;
    let mut gateways: HashMap<&str, Option<String>> = HashMap::new();
    let mut ungatewayed: HashSet<&str> = HashSet::new();
    for ip in ips {
        if excluded.contains(ip) {
            continue;
        }
        let family = if ip.is_ipv6() { "-inet6" } else { "-inet" };
        let gw = gateways
            .entry(family)
            .or_insert_with(|| default_gateway(family));
        let Some(gw) = gw.as_deref() else {
            // Worth saying: an address in a family with no default route is one
            // this host cannot reach at all, so it is not merely un-excluded.
            ungatewayed.insert(family);
            continue;
        };
        let s = ip.to_string();
        let _ = Command::new("route")
            .args(["-n", "delete", family, "-host", &s])
            .status();
        let ok = Command::new("route")
            .args(["-n", "add", family, "-host", &s, gw])
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if ok {
            excluded.push(*ip);
            added += 1;
        }
    }
    for family in ungatewayed {
        tracing::warn!(
            family,
            "no default gateway for this family; cannot keep iroh's traffic there \
             off the exit tunnel"
        );
    }
    if added > 0 {
        tracing::debug!(
            added,
            total = excluded.len(),
            "excluded IPs from the exit tunnel"
        );
    }
    drop(excluded);
    if added > 0
        && let Err(error) = pf_client::refresh_client_filter()
    {
        tracing::warn!(%error, "could not refresh transport exclusions");
    }
}

/// Remove the host routes installed by [`exclude_from_tunnel`].
#[cfg(target_os = "macos")]
pub fn remove_tunnel_exclusions() {
    let mut excluded = EXCLUDED_IPS.lock().unwrap();
    for ip in excluded.drain(..) {
        let family = if ip.is_ipv6() { "-inet6" } else { "-inet" };
        let _ = Command::new("route")
            .args(["-n", "delete", family, "-host", &ip.to_string()])
            .status();
    }
}

/// Per-network allow policy for peers using this node as an exit node, consulted
/// on the gateway's inbound data path (`forward::evaluate_inbound`). Cheap to clone
/// (Arc-backed) and swapped wholesale whenever the allow-lists change. Empty until
/// the data plane activates and populates it from config, so a node that offers no
/// exit (or is on standby) transits nothing.
#[derive(Clone, Default)]
pub struct ExitServer {
    pub ipv4: ipv4::Nat,
    v4_uplink: Arc<AtomicBool>,
    /// Whether `enable` routed the IPv4 lease pool to the TUN. A host route
    /// overlapping the pool turns off IPv4 transit only, not the gateway.
    v4_pool: Arc<AtomicBool>,
    nets: Arc<ArcSwap<HashMap<SmolStr, Allow>>>,
    /// The gateway's own addresses, refused as transit destinations: a packet to
    /// one of them would be local-delivered by the kernel, reaching this host's
    /// services without ever passing its irohif inbound firewall.
    self_addrs: Arc<ArcSwap<HashSet<IpAddr>>>,
    /// Whether this host can actually egress IPv6. Sampled by `apply_os`
    /// alongside `self_addrs`, and re-probed on the reconverge that publishes it
    /// ([`refresh_uplinks`](Self::refresh_uplinks)), since on a gateway
    /// `apply_os` only runs on `irohif up` and on a local `irohif exit-node` command.
    /// Advertised as `Member.exit_families` so an IPv6-only client can tell a
    /// gateway it can use from one that would take its traffic and have nowhere
    /// to send it.
    v6_uplink: Arc<AtomicBool>,
    /// The IPv6 prefixes this host is directly attached to, refused as transit
    /// destinations for the same reason `self_addrs` is: they are reachable from
    /// the gateway but are not "the internet", so forwarding into them turns an
    /// exit offer into a way onto the gateway's LAN.
    ///
    /// The IPv4 side of this was free: `is_transitable` refuses `is_private()`,
    /// which is where a v4 LAN lives by definition. IPv6 has no such rule -- a
    /// home or office LAN is normally a *global* /64 delegated by the ISP, which
    /// `is_transitable` cannot tell from any other global address. So the answer
    /// has to be read from the host rather than derived, which is what this is.
    on_link: Arc<ArcSwap<Vec<Ipv6Prefix>>>,
    on_link_v4: Arc<ArcSwap<Vec<Ipv4Prefix>>>,
    /// The clients whose exit traffic has to leave through this host's Tor
    /// client, plus the kernel state last applied for them. See [`TorState`].
    ///
    /// Linux only: the rules are nftables DNAT onto a loopback `TransPort` and
    /// `DNSPort`, which is a Linux gateway implementation detail.
    #[cfg(target_os = "linux")]
    tor: Arc<Mutex<TorState>>,
}

/// The gateway's Tor egress state: the persisted client set and the pair of
/// address sets it was last written into the kernel from.
///
/// Both live behind one lock with the set they describe, so a client joining
/// while another client's ruleset is being built cannot produce a ruleset for a
/// set that never existed. The lock therefore covers a short file read, one
/// `nft` run and one `sysctl` write — the calls the gateway already runs on the
/// blocking pool — and nothing else. Every method that takes it is blocking, and
/// every caller is expected to be on that pool; see [`ExitServer::apply_tor`].
#[cfg(target_os = "linux")]
#[derive(Default)]
struct TorState {
    /// Read from [`tor::TOR_CLIENTS_FILE`] on first use, and `Some` even when
    /// that read failed: no client is ever invented from a file nobody can read.
    /// The empty set it holds then is "no rules to write", not "nothing is owed":
    /// [`ExitServer::tor_expected`] counts an unreadable set as owed, and the
    /// `load_error` below is what tells the two apart.
    clients: Option<tor::TorClients>,
    /// Why the set could not be read, while it could not. Kept so [`apply_tor`]
    /// keeps failing instead of writing an empty ruleset over one that may still
    /// be protecting the clients of a file we simply cannot parse, and cleared by
    /// [`set_tor_client`], which rewrites the file from what it knows.
    ///
    /// It also decides what [`tor_expected`] answers while it is set: a set
    /// nobody can read may have clients in it, so they are expected.
    ///
    /// [`apply_tor`]: ExitServer::apply_tor
    /// [`set_tor_client`]: ExitServer::set_tor_client
    /// [`tor_expected`]: ExitServer::tor_expected
    load_error: Option<String>,
    /// The `(clients4, clients6)` pair [`tor::TOR_TABLE`] was last built from,
    /// so a re-announcement of an unchanged set never touches the kernel.
    /// `None` until something is applied, and again after a teardown, which is
    /// what makes the next apply unconditional.
    applied: Option<(BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>)>,
}

/// An IPv4 network directly attached to the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Prefix {
    addr: Ipv4Addr,
    len: u32,
}

impl Ipv4Prefix {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX << (32 - self.len);
        u32::from(ip) & mask == u32::from(self.addr) & mask
    }
}

/// An IPv6 prefix the gateway is directly attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Prefix {
    addr: Ipv6Addr,
    len: u8,
}

impl Ipv6Prefix {
    /// Whether `ip` falls inside this prefix.
    fn contains(&self, ip: Ipv6Addr) -> bool {
        if self.len == 0 || self.len > 128 {
            return false;
        }
        let shift = 128 - u32::from(self.len);
        (u128::from(self.addr) >> shift) == (u128::from(ip) >> shift)
    }
}

/// Who may route out through us on one network.
#[derive(Clone, Default)]
struct Allow {
    /// `irohif exit-node allow <net> '*'`: any member of the network.
    any: bool,
    /// Specific permitted user identities.
    users: HashSet<EndpointId>,
}

impl ExitServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `user` may route non-mesh traffic out through us on `network`.
    /// False unless the data plane is up and the network lists the user (or `*`).
    pub fn allows(&self, network: &str, user: &EndpointId) -> bool {
        self.nets
            .load()
            .get(network)
            .is_some_and(|a| a.any || a.users.contains(user))
    }

    /// Whether `dst` is one of the gateway's own addresses (so transit to it must
    /// be refused; see `self_addrs`).
    pub fn is_self_addr(&self, dst: IpAddr) -> bool {
        self.self_addrs.load().contains(&dst)
    }

    /// Replace the set of the gateway's own addresses. Refreshed on every
    /// reconcile ([`apply_os`](Self::apply_os)) from the host's interfaces.
    pub fn set_self_addrs(&self, addrs: HashSet<IpAddr>) {
        self.self_addrs.store(Arc::new(addrs));
    }

    /// Whether `dst` is on a network this gateway is directly attached to (so
    /// transit to it must be refused; see `on_link`).
    pub fn is_on_link(&self, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V4(v4) => self
                .on_link_v4
                .load()
                .iter()
                .any(|prefix| prefix.contains(v4)),
            IpAddr::V6(v6) => self.on_link.load().iter().any(|prefix| prefix.contains(v6)),
        }
    }

    /// Replace the set of directly-attached IPv6 prefixes. Refreshed alongside
    /// [`set_self_addrs`](Self::set_self_addrs).
    pub fn set_on_link(&self, prefixes: Vec<Ipv6Prefix>) {
        self.on_link.store(Arc::new(prefixes));
    }

    /// Whether we currently offer an exit node on any network (drives whether the
    /// kernel forwarding/NAT should be installed).
    pub fn is_active(&self) -> bool {
        !self.nets.load().is_empty()
    }

    /// Whether we currently offer an exit node on `network`. This is the loaded
    /// runtime policy, not the config: false on standby or after a failed enable,
    /// which is exactly what the roster advertisement has to reflect.
    pub fn is_offering(&self, network: &str) -> bool {
        self.nets.load().contains_key(network)
    }

    /// Whether an exit node we offer can carry IPv4: an IPv4 uplink and a
    /// translation pool the kernel accepted.
    pub fn offers_v4(&self) -> bool {
        self.v4_uplink.load(Ordering::Relaxed) && self.v4_pool.load(Ordering::Relaxed)
    }

    /// Whether an exit node we offer can carry IPv6. Read at the same moment as
    /// [`is_offering`](Self::is_offering) when publishing the roster claim, so the
    /// two never disagree about what this host does.
    pub fn offers_v6(&self) -> bool {
        self.v6_uplink.load(Ordering::Relaxed)
    }

    /// Re-probe the IPv6 uplink, for the reconverge that publishes the claim.
    ///
    /// `apply_os` samples it too, but on a gateway that path only runs on `irohif up`
    /// and on a local `irohif exit-node` command, so a box that gains IPv6 an hour
    /// later would keep advertising IPv4-only until the next `irohif up`. This runs
    /// on the roster's own cadence instead. Spawns a process, so callers put it on
    /// the blocking pool; a no-op unless we actually offer an exit node.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    pub fn refresh_uplinks(&self) {
        if self.is_active() {
            self.v6_uplink.store(has_v6_uplink(), Ordering::Relaxed);
            self.v4_uplink.store(has_v4_uplink(), Ordering::Relaxed);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    pub fn refresh_uplinks(&self) {}

    /// Rebuild the policy from `(network name, allow-list)` pairs. An allow entry
    /// is `"*"` (any member) or a user-identity hex; unparseable entries are
    /// skipped. Networks with an empty list are omitted, so `is_active` reflects
    /// real offers.
    pub fn reload<'a>(&self, entries: impl IntoIterator<Item = (&'a str, &'a [String])>) {
        let mut nets: HashMap<SmolStr, Allow> = HashMap::new();
        for (name, allow_list) in entries {
            if allow_list.is_empty() {
                continue;
            }
            let mut allow = Allow::default();
            for entry in allow_list {
                if entry == "*" {
                    allow.any = true;
                } else if let Ok(id) = entry.parse::<EndpointId>() {
                    allow.users.insert(id);
                }
            }
            nets.insert(SmolStr::new(name), allow);
        }
        self.nets.store(Arc::new(nets));
    }

    /// Follow a network renamed on this node: its allow-list is now consulted
    /// under `to`. Leaves the policy alone when the network offers no exit,
    /// including on standby, when nothing is loaded.
    pub fn rename_network(&self, from: &str, to: &str) {
        self.nets.rcu(|nets| {
            let mut nets = HashMap::clone(nets);
            if let Some(allow) = nets.remove(from) {
                nets.insert(SmolStr::new(to), allow);
            }
            nets
        });
    }

    /// Drop all exit offers (data plane going to standby). Pair with
    /// [`apply_os`](Self::apply_os) to take the kernel state down with them.
    pub fn clear(&self) {
        self.nets.store(Arc::default());
    }

    /// Re-read the host's addresses and on-link prefixes that transit is refused
    /// to. Runs on every reconcile and on the daemon's periodic kernel check, so a
    /// new lease or interface is covered within one tick instead of at the next
    /// `irohif up`. Spawns a process; callers keep it off the async runtime.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    pub fn refresh_host_interfaces(&self) {
        let host = host_interfaces();
        if **self.self_addrs.load() != host.addrs {
            self.set_self_addrs(host.addrs);
        }
        if **self.on_link.load() != host.on_link {
            self.set_on_link(host.on_link);
        }
        if **self.on_link_v4.load() != host.on_link_v4 {
            self.on_link_v4.store(Arc::new(host.on_link_v4));
        }
    }

    /// Reconcile the kernel forwarding/NAT with the current offer state: install it
    /// when we offer an exit on some network, remove it when we don't. Both
    /// directions are idempotent, so this is safe to call on every change.
    ///
    /// [`enable`] is not atomic (forwarding is on before the NAT rules load), so a
    /// failure rolls the whole thing back *and* drops the offers: a gateway that
    /// forwards but cannot masquerade would push overlay-sourced packets out its
    /// uplink un-NAT'd, which never gets a reply and looks like source spoofing to
    /// everyone upstream. Returns a user-facing message when that happens.
    ///
    /// The Tor egress rules go in at the same point and for the same reason: a
    /// client that asked for Tor must never have a moment where forwarding carries
    /// it out directly. That is why they are installed *before* [`enable`] and
    /// re-installed after it (see [`Self::apply_tor`]): the first pass covers a
    /// restart, where the persisted set has to be back before forwarding is on,
    /// and it is built from the IPv4 pool [`enable`] is *about* to accept, since
    /// on a first activation the stored state is still "no pool". The second pass
    /// then covers the one case the guess can be wrong in: [`enable`] refusing
    /// that pool over a route conflict, which only shrinks `clients4`.
    #[must_use]
    pub fn apply_os(&self, tun_name: &str) -> Option<String> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        if self.is_active() {
            self.refresh_host_interfaces();
            // Re-read rather than cache: an uplink gains or loses IPv6 with a
            // lease or a link change, and the claim we publish has to follow.
            self.v6_uplink.store(has_v6_uplink(), Ordering::Relaxed);
            self.v4_uplink.store(has_v4_uplink(), Ordering::Relaxed);
            let enabled = crate::config::config_dir().and_then(|dir| {
                // A lease file we cannot read costs IPv4 transit, not the
                // gateway: IPv6 needs no leases.
                let leases = self.ipv4.initialize(dir.join("exit-ipv4-leases.json"));
                if let Err(error) = &leases {
                    tracing::warn!(%error, "IPv4 exit leases unavailable; IPv4 transit is off");
                }
                let v4_pool = leases.is_ok() && self.v4_uplink.load(Ordering::Relaxed);
                // Built from the pool `enable` is about to accept, not from
                // `self.v4_pool`, which is still false on a first activation:
                // an empty `clients4` would let those clients' IPv4 forward out
                // directly until the apply below caught up.
                //
                // Force: whatever the kernel holds came from another process or
                // was flushed, so the current set is written unconditionally.
                if let Err(error) = self.apply_tor(tun_name, true, v4_pool) {
                    // Owed rules we could not install: `enable` must not run, or
                    // forwarding would carry those clients out directly. The
                    // rollback below is the outer error arm's, which reads the
                    // same as a failed enable because that is what this is.
                    if self.tor_expected() {
                        return Err(anyhow::anyhow!("Tor egress rules: {error}"));
                    }
                    tracing::warn!(%error, "could not apply exit-node Tor egress rules");
                }
                enable(tun_name, v4_pool)
            });
            match enabled {
                Ok(v4_pool) => self.v4_pool.store(v4_pool, Ordering::Relaxed),
                Err(e) => {
                    disable();
                    self.clear();
                    self.v4_pool.store(false, Ordering::Relaxed);
                    tracing::warn!(error = %e, "failed to enable exit-node forwarding/NAT");
                    return Some(format!("failed to enable exit node: {e}"));
                }
            }
            // `enable` just decided whether the IPv4 pool is on, and the rules
            // above were built from what it was expected to decide. Unforced, so
            // an unchanged set costs nothing; when `enable` refused the pool over
            // a route conflict, this is what drops the leases back out of
            // `clients4`, which is the safe direction.
            if let Err(error) =
                self.apply_tor(tun_name, false, self.v4_pool.load(Ordering::Relaxed))
            {
                if self.tor_expected() {
                    disable();
                    self.clear();
                    self.v4_pool.store(false, Ordering::Relaxed);
                    tracing::warn!(%error, "failed to apply exit-node Tor egress rules");
                    return Some(format!(
                        "failed to enable exit node: Tor egress rules: {error}"
                    ));
                }
                tracing::warn!(%error, "could not apply exit-node Tor egress rules");
            }
        } else {
            disable();
            // `disable` already dropped the Tor table, so the remembered pair is
            // stale: forgetting it is what makes the next enable rebuild.
            self.tear_down_tor(tun_name);
            self.v6_uplink.store(false, Ordering::Relaxed);
            self.v4_uplink.store(false, Ordering::Relaxed);
            self.v4_pool.store(false, Ordering::Relaxed);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        let _ = tun_name;
        None
    }
}

/// Tor egress on a gateway, as kernel state: which clients' traffic is redirected
/// into the local Tor client, and the last ruleset that said so.
///
/// Every method here is blocking (a small file read or write, an `nft` run, a
/// `sysctl` write): callers put them on the blocking pool.
#[cfg(target_os = "linux")]
impl ExitServer {
    /// Whether a Tor client's rules are currently owed: whether the set has a
    /// client in it, or could not be read, which answers the same.
    ///
    /// A file we cannot parse is not an empty set. Its clients are still out
    /// there and would forward directly, so an unknown set reads as "there are
    /// clients": [`Self::apply_os`] then refuses to enable the gateway rather
    /// than install no rules for them. [`Self::set_tor_client`] is the way out,
    /// and it is one re-announcement away (at most 30 seconds): a client's own
    /// request rewrites the file and clears the error.
    ///
    /// Reads the file on first use, like [`Self::tor_clients_on`], so a daemon
    /// whose first question is this one still sees the clients it persisted. From
    /// then on it is a lock and this answer, which is what the periodic kernel
    /// watch needs to know whether [`tor::TOR_TABLE`] should be there.
    pub fn tor_expected(&self) -> bool {
        let mut state = self
            .tor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The error is not reported from here: `apply_tor_locked` logs it when it
        // refuses to act on the set. What matters to this question is only that
        // there might be clients, so it answers yes.
        match tor_clients(&mut state) {
            Err(_) => true,
            Ok(clients) => !clients.is_empty(),
        }
    }

    /// The clients this gateway carries through Tor on `network`, for status.
    ///
    /// Reads the file on first use, so a gateway that restarted still reports the
    /// clients it remembered. That read is the same order of work as the config
    /// read the exit-node status reply already does, which is why it needs no
    /// blocking pool of its own.
    pub fn tor_clients_on(&self, network: &str) -> Vec<EndpointId> {
        let mut state = self
            .tor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match tor_clients(&mut state) {
            // A read failure is logged and reads as no clients: status must never
            // be the thing that takes the daemon down.
            Err(error) => {
                tracing::warn!(%error, "could not read the exit Tor client set");
                Vec::new()
            }
            Ok(clients) => clients
                .iter()
                .filter(|(name, _)| *name == network)
                .map(|(_, client)| client)
                .collect(),
        }
    }

    /// Record (`enabled`) or forget one client, persist the set, and — when this
    /// node is serving — install the rules that follow from it.
    ///
    /// The file is written **before** the rules are applied, so a crash between
    /// the two leaves a file that re-applies the same set on the next start
    /// rather than a client the gateway has forgotten.
    ///
    /// A set that could not be read is reported and then rewritten from what this
    /// call knows: the client re-announces every 30 seconds, so a corrupt file
    /// heals instead of blocking the client's protection.
    pub fn set_tor_client(
        &self,
        tun: &str,
        network: &str,
        client: EndpointId,
        enabled: bool,
    ) -> anyhow::Result<()> {
        let mut state = self
            .tor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(error) = tor_clients(&mut state) {
            tracing::warn!(%error, "could not read the exit Tor client set; rewriting it");
        }
        let clients = state.clients.as_mut().expect("tor_clients leaves a set");
        // Re-announcements are the common case and must cost nothing: unchanged
        // means no write and no new ruleset.
        if clients.set(network, client, enabled) {
            clients
                .save(&tor_clients_path()?)
                .with_context(|| format!("persisting the exit Tor clients of {network}"))?;
            // The file is whole again, so an apply may act on it.
            state.load_error = None;
        }
        if self.is_active() {
            // The gateway is already forwarding, so the pool is whatever `enable`
            // accepted for it and the stored flag is the answer.
            self.apply_tor_locked(&mut state, tun, false, self.v4_pool.load(Ordering::Relaxed))?;
        }
        Ok(())
    }

    /// Install [`tor::TOR_TABLE`] for the current client set, or take it away when
    /// the set is empty.
    ///
    /// `force` rebuilds the rules even when the address sets have not changed,
    /// which is what a reconcile after the kernel lost the table needs; otherwise
    /// an unchanged set is left alone.
    ///
    /// `v4_pool` is the IPv4 pool state the rules are built for: the server's own
    /// `v4_pool` flag once `enable` has decided it, and, for the pass that runs
    /// before `enable`, the value being handed to `enable`. The caller owns that
    /// choice because the stored flag only catches up after `enable` returns —
    /// reading it there would build the first ruleset with an empty `clients4` on
    /// a first activation.
    ///
    /// Blocking, and holds the state lock across the `nft` and `sysctl` calls, so
    /// two applies cannot interleave and remember a pair neither of them wrote.
    /// Callers run it on the blocking pool; nothing else may take that lock from
    /// an async context.
    pub fn apply_tor(&self, tun: &str, force: bool, v4_pool: bool) -> anyhow::Result<()> {
        let mut state = self
            .tor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.apply_tor_locked(&mut state, tun, force, v4_pool)
    }

    fn apply_tor_locked(
        &self,
        state: &mut TorState,
        tun: &str,
        force: bool,
        v4_pool: bool,
    ) -> anyhow::Result<()> {
        // Before anything is written: a file we cannot read is not a set we may
        // act on. The in-memory set stays empty (fail closed) and whatever table
        // is already loaded stays as it was, which is the closest to a closed
        // state we can get without knowing who the clients are.
        tor_clients(state)?;
        let sets = tor_address_sets(
            state.clients.as_ref().expect("tor_clients leaves a set"),
            v4_pool,
            |lease| self.ipv4.reserve(lease),
        );
        for (client, error) in &sets.unreserved {
            tracing::warn!(
                client = %client.fmt_short(),
                %error,
                "no IPv4 lease for this Tor client, so its IPv4 has no transit at all"
            );
        }
        if !force && state.applied.as_ref() == Some(&(sets.v4.clone(), sets.v6.clone())) {
            return Ok(());
        }
        load_tor_table(&tor::tor_nft_ruleset(tun, &sets.v4, &sets.v6))?;
        // Only worth raising while an IPv4 redirect exists: without it the
        // sysctl would open a path nothing uses.
        set_route_localnet(tun, !sets.v4.is_empty())?;
        tracing::info!(
            tun,
            clients4 = sets.v4.len(),
            clients6 = sets.v6.len(),
            "exit-node Tor egress rules applied"
        );
        state.applied = Some((sets.v4, sets.v6));
        Ok(())
    }

    /// Forget the applied pair and put `route_localnet` back, for the teardown
    /// path. [`disable`] has already dropped [`tor::TOR_TABLE`], so the next
    /// enable must rebuild rather than compare against rules that are gone.
    fn tear_down_tor(&self, tun: &str) {
        self.tor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .applied = None;
        if let Err(error) = set_route_localnet(tun, false) {
            tracing::debug!(%error, "could not lower route_localnet on the TUN");
        }
    }
}

/// Tor egress is a Linux gateway feature; the other platforms have no rules to
/// install, so every method succeeds and nothing is ever owed.
#[cfg(not(target_os = "linux"))]
impl ExitServer {
    pub fn tor_expected(&self) -> bool {
        false
    }

    pub fn tor_clients_on(&self, _network: &str) -> Vec<EndpointId> {
        Vec::new()
    }

    pub fn set_tor_client(
        &self,
        _tun: &str,
        _network: &str,
        _client: EndpointId,
        _enabled: bool,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    pub fn apply_tor(&self, _tun: &str, _force: bool, _v4_pool: bool) -> anyhow::Result<()> {
        Ok(())
    }

    fn tear_down_tor(&self, _tun: &str) {}
}

/// `config_dir()/TOR_CLIENTS_FILE`: where the Tor client set is persisted.
#[cfg(target_os = "linux")]
fn tor_clients_path() -> Result<PathBuf> {
    Ok(crate::config::config_dir()?.join(tor::TOR_CLIENTS_FILE))
}

/// The client set, read from disk on first use.
///
/// A read that fails leaves an empty set behind and returns the error: no client
/// is invented from a file nobody can read, and the caller decides what the
/// failure costs. The error is kept, so an *apply* stays refused (and touches no
/// rules) until a client's own request rewrites the file, rather than writing an
/// empty ruleset over the one still protecting whoever is in it.
#[cfg(target_os = "linux")]
fn tor_clients(state: &mut TorState) -> Result<&tor::TorClients> {
    if state.clients.is_none() {
        match tor_clients_path().and_then(|path| tor::TorClients::load(&path)) {
            Ok(clients) => state.clients = Some(clients),
            Err(error) => {
                state.clients = Some(tor::TorClients::default());
                state.load_error = Some(format!("{error:#}"));
            }
        }
    }
    let clients = state.clients.as_ref().expect("loaded above");
    match &state.load_error {
        Some(error) => Err(anyhow::anyhow!(error.clone())),
        None => Ok(clients),
    }
}

/// The `clients4`/`clients6` sets a Tor ruleset is built from, and the clients
/// that got no IPv4 address.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct TorAddressSets {
    v4: BTreeSet<Ipv4Addr>,
    v6: BTreeSet<Ipv6Addr>,
    /// `(client, error)` for each client whose lease could not be reserved.
    unreserved: Vec<(EndpointId, String)>,
}

/// Compute the sets [`tor::tor_nft_ruleset`] takes from the client list, asking
/// `reserve` for each client's IPv4 lease address.
///
/// Pure apart from `reserve`, so the rules that matter here are testable without
/// a NAT, a config dir or a kernel: every client's mesh address is rejected into
/// Tor in IPv6, and only clients the IPv4 pool is on for get a lease address.
/// `v4_pool` is the pool state the caller applies for — what `enable` accepted,
/// or what it is about to be asked for — so a host whose pool never got its route
/// has no addresses in `clients4` (nothing could translate them).
///
/// A client whose lease cannot be reserved is left out of `clients4` with its
/// error reported rather than dropped quietly. That closes its IPv4 instead of
/// leaking it: the lease is what the data path translates with, so without one
/// there is no packet of its to forward in the first place. Its IPv6 entry stays,
/// so its IPv6 is still rejected.
#[cfg(target_os = "linux")]
fn tor_address_sets<E: std::fmt::Display>(
    clients: &tor::TorClients,
    v4_pool: bool,
    mut reserve: impl FnMut(ipv4::Lease) -> std::result::Result<Ipv4Addr, E>,
) -> TorAddressSets {
    let mut sets = TorAddressSets {
        v6: clients.clients6(),
        ..TorAddressSets::default()
    };
    if !v4_pool {
        return sets;
    }
    for (network, client) in clients.iter() {
        let peer = crate::membership::derive_ipv6(&client);
        let lease = ipv4::Lease {
            peer,
            network: SmolStr::new(network),
        };
        match reserve(lease) {
            Ok(addr) => {
                sets.v4.insert(addr);
            }
            Err(error) => sets.unreserved.push((client, error.to_string())),
        }
    }
    sets
}

/// Whether an exit node will transit a packet to `dst`. An exit node is an
/// *internet* gateway, so it forwards to globally-routable addresses only.
///
/// Everything the gateway can reach but the internet cannot is refused: its own
/// loopback, its private LAN (RFC 1918 / unique-local), link-local (which on a
/// cloud host includes `169.254.169.254`, the instance metadata service handing
/// out credentials), multicast, and the unspecified/broadcast addresses. Without
/// this, permitting a peer to route out through us would silently also hand it the
/// inside of our network and our cloud identity. Reaching a gateway's LAN is a
/// separate capability (a subnet router), not something an exit-node offer should
/// imply.
///
/// The overlay's own ranges are refused too. The data path never asks about them
/// (it routes an overlay destination to its peer long before considering transit),
/// but this is the whole answer to "may we forward this?", so it should not depend
/// on its caller having already checked.
/// Every address configured on this host's interfaces, asked of the OS
/// (`ip -o addr` on Linux, `ifconfig -a` on the BSDs). Best-effort: an empty set
/// on failure, which only costs the self-address transit refusal its input (the
/// LAN/loopback refusals in [`is_transitable`] do not depend on it).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn host_interfaces() -> HostInterfaces {
    #[cfg(target_os = "linux")]
    let out = Command::new("ip").args(["-o", "addr", "show"]).output();
    #[cfg(not(target_os = "linux"))]
    let out = Command::new("ifconfig").arg("-a").output();
    match out {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_host_interfaces(&text)
        }
        _ => HostInterfaces::default(),
    }
}

/// One read of the host's interface list: what the gateway must refuse as a
/// transit destination, in both of the forms it takes.
#[derive(Default)]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
pub struct HostInterfaces {
    pub addrs: HashSet<IpAddr>,
    pub on_link: Vec<Ipv6Prefix>,
    pub on_link_v4: Vec<Ipv4Prefix>,
}

/// Read interface addresses and directly-attached IPv6 prefixes from Linux's
/// `ip -o addr` or BSD's `ifconfig -a` output in one pass.
///
/// Only global unicast (`2000::/3`) is kept, and only `32 <= len < 128`. Everything
/// narrower than /128 is already covered by `self_addrs`, and everything the other
/// bounds exclude is either refused by [`is_transitable`] anyway (link-local, ULA,
/// loopback, the overlay) or is not a prefix a host is plausibly attached to. The
/// lower bound matters most: a misparse that yielded a short prefix would refuse
/// transit to most of the internet and break the exit node outright, so the
/// failure mode of this parser is bounded on the side that keeps traffic flowing.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
pub(crate) fn parse_host_interfaces(out: &str) -> HostInterfaces {
    let toks: Vec<&str> = out.split_whitespace().collect();
    let mut interfaces = HostInterfaces::default();
    for (i, tok) in toks.iter().enumerate() {
        if *tok != "inet" && *tok != "inet6" {
            continue;
        }
        let Some(raw) = toks.get(i + 1) else { break };

        let addr = raw.split(['/', '%']).next().unwrap_or(raw);
        if let Ok(addr) = addr.parse::<IpAddr>() {
            interfaces.addrs.insert(addr);
        }
        if *tok == "inet" {
            if let Ok(addr) = addr.parse::<Ipv4Addr>() {
                let len = raw
                    .split_once('/')
                    .and_then(|(_, len)| len.parse::<u32>().ok())
                    .or_else(|| {
                        let mask = toks.get(i + 2..i + 4)?;
                        if mask[0] != "netmask" {
                            return None;
                        }
                        let bits = if let Some(hex) = mask[1].strip_prefix("0x") {
                            u32::from_str_radix(hex, 16).ok()?
                        } else {
                            u32::from(mask[1].parse::<Ipv4Addr>().ok()?)
                        };
                        (bits.leading_ones() + bits.trailing_zeros() == 32)
                            .then_some(bits.leading_ones())
                    });
                if let Some(len) = len.filter(|len| (1..=32).contains(len)) {
                    interfaces.on_link_v4.push(Ipv4Prefix { addr, len });
                }
            }
            continue;
        }

        let addr_part = raw.split('%').next().unwrap_or(raw);
        let (addr_str, inline_len) = match addr_part.split_once('/') {
            Some((a, l)) => (a, l.parse::<u8>().ok()),
            None => (addr_part, None),
        };
        let Ok(addr) = addr_str.parse::<Ipv6Addr>() else {
            continue;
        };
        let len = inline_len.or_else(|| {
            (toks.get(i + 2) == Some(&"prefixlen")).then(|| toks.get(i + 3)?.parse().ok())?
        });
        let Some(len) = len else { continue };
        // Global unicast only, and wide enough to be a network rather than a host
        // yet narrow enough not to swallow the internet. See the doc above.
        if !(32..128).contains(&len) || (addr.segments()[0] & 0xe000) != 0x2000 {
            continue;
        }
        let prefix = Ipv6Prefix { addr, len };
        if !interfaces.on_link.contains(&prefix) {
            interfaces.on_link.push(prefix);
        }
    }
    interfaces
}

/// Inspect the physical default, excluding our own full-tunnel routes.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn has_v6_uplink() -> bool {
    default_interface("-inet6").is_some()
}

/// Whether `name` is a tunnel interface rather than a physical uplink: `utun*` on
/// macOS, `tun*` on FreeBSD.
#[cfg(any(target_os = "macos", target_os = "freebsd", test))]
fn is_tunnel_iface(name: &str) -> bool {
    name.starts_with("utun") || name.starts_with("tun")
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn has_v4_uplink() -> bool {
    default_interface("-inet").is_some()
}

/// Client-side exit-node selection: the peer this node routes all its non-mesh
/// traffic through, on a specific network. Consulted by the forwarding loop
/// (outbound routing to the exit peer) and the inbound path (accepting the exit
/// peer's return traffic). Cheap to clone (Arc-backed); `None` == direct egress.
#[derive(Clone, Default)]
pub struct ExitClient {
    inner: Arc<ArcSwapOption<ExitSelection>>,
}

/// The resolved exit peer for the client role.
#[derive(Clone)]
pub struct ExitSelection {
    /// The exit peer's user identity, matched against a datagram sender to accept
    /// its return traffic. (Folds multi-device peers via the device/user map.)
    pub peer_user: EndpointId,
    /// The exit peer's mesh IPv6, used to look up its live route and to dial it.
    pub ipv6: Ipv6Addr,
    /// The network we route through the exit peer on (so we tag the datagram with
    /// that network's handle, which its allow-list is scoped to).
    pub network: SmolStr,
    /// Which families this tunnel carries: [`ExitFamilies::tunnelled`] of the
    /// gateway's claim and our own data plane. Never `Unknown` or `Neither`, since
    /// a selection that carries nothing is refused rather than installed.
    ///
    /// Routing claims both families either way, so a family the tunnel does not
    /// carry is dropped rather than leaked. This is what the data plane, the DNS
    /// override and status read, held here so they describe the same tunnel.
    pub carries: ExitFamilies,
}

impl ExitClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current exit selection, if any.
    pub fn selection(&self) -> Option<Arc<ExitSelection>> {
        self.inner.load_full()
    }

    /// Whether we route non-mesh traffic through an exit peer.
    pub fn is_active(&self) -> bool {
        self.inner.load().is_some()
    }

    /// Whether return traffic arriving from a peer whose verified mesh address is
    /// `peer_v6` is our own exit-node return traffic. The sender's address is
    /// derived by the reader from our own roster (so it cannot be forged), which
    /// makes it a more robust match than the resolved user identity (a
    /// device-vs-user-key mismatch would wrongly reject every reply). Matches by
    /// identity *or* address.
    pub fn is_return_from(&self, peer_user: &EndpointId, peer_v6: Ipv6Addr) -> bool {
        self.inner
            .load()
            .as_ref()
            .is_some_and(|s| &s.peer_user == peer_user || s.ipv6 == peer_v6)
    }

    /// Set (or with `None`, clear) the exit selection.
    pub fn set(&self, selection: Option<ExitSelection>) {
        self.inner.store(selection.map(Arc::new));
    }

    /// Follow a network renamed on this node: a selection on `from` now tags its
    /// traffic with, and routes it on, `to`.
    pub fn rename_network(&self, from: &str, to: &str) {
        self.inner.rcu(|selection| match selection {
            Some(s) if s.network == from => Some(Arc::new(ExitSelection {
                network: SmolStr::new(to),
                ..ExitSelection::clone(s)
            })),
            other => other.clone(),
        });
    }
}

/// Select DNS upstreams reachable through the exit. Explicit replacements stay
/// authoritative; unavailable families are blocked instead of leaving directly.
pub fn tunnel_upstreams(
    carries: ExitFamilies,
    configured: &crate::config::ServerOverride,
) -> Vec<SocketAddr> {
    dns::tunnel_upstreams(carries, configured)
}

/// This node's exit-node state as the inbound data path needs it: the gateway allow
/// policy, our own client selection, and our mesh addresses (to confirm that return
/// traffic from the exit peer is really addressed to us). Cheap to clone; built per
/// peer reader from the daemon's registry.
#[derive(Clone)]
pub struct ExitContext {
    pub server: ExitServer,
    pub client: ExitClient,
    pub my_v6: Ipv6Addr,
}

impl Default for ExitContext {
    fn default() -> Self {
        Self {
            server: ExitServer::new(),
            client: ExitClient::new(),
            my_v6: Ipv6Addr::UNSPECIFIED,
        }
    }
}

// ---------------------------------------------------------------------------
// Kernel state, shared across the platforms that implement a gateway
// ---------------------------------------------------------------------------

/// Ranges that never reach the internet, so a client guard that blocks them
/// protects nothing: RFC 1918, CGNAT (Tailscale), loopback, link-local,
/// multicast and broadcast, and their IPv6 counterparts. Selecting an exit keeps
/// these reachable directly.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const NON_INTERNET_V4: [&str; 8] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
];
#[cfg(any(target_os = "linux", target_os = "macos"))]
const NON_INTERNET_V6: [&str; 4] = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

/// The overlay source range a gateway masquerades when forwarding out its uplink.
/// One family, because the overlay only ever carries one.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
const V6_OVERLAY: &str = "200::/7";

/// The forwarding sysctls a gateway turns on: paths under `/proc/sys` on Linux,
/// dotted names for `sysctl(8)` on the BSDs.
#[cfg(target_os = "linux")]
const V4_FORWARD: &str = "net/ipv4/ip_forward";
#[cfg(target_os = "linux")]
const V6_FORWARD: &str = "net/ipv6/conf/all/forwarding";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const V4_FORWARD: &str = "net.inet.ip.forwarding";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const V6_FORWARD: &str = "net.inet6.ip6.forwarding";

/// What [`enable`] changed, so [`disable`] can put it back. Written to disk rather
/// than kept in memory because the panic hook (which `abort()`s) has to be able to
/// tear the gateway down, and because a crashed daemon must never leave the host
/// forwarding: the next start, or a hand-run `irohif down`, restores from this file.
///
/// Present-but-empty fields mean "we could not read the original, so do not touch
/// it on the way out". `pf_token` is BSD-only (see [`pf_enable`]).
///
/// `v4` is IPv4 forwarding as it was when we turned it on for the lease pool,
/// and empty while we have not. It is stored as `v4_set`: older builds wrote a
/// `v4` they never changed, and restoring that would undo whatever set it since.
///
/// `extra` holds further sysctls to put back after `v4`/`v6`, in order: on Linux the
/// per-interface IPv6 `forwarding` values (writing `all` overwrites every one of
/// them) and any `accept_ra` we raised. Each is its own `sysctl:<path>=<value>` line,
/// which an older build reading the file skips, and a file an older build wrote
/// simply has none.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[derive(Default)]
struct Snapshot {
    v4: String,
    v6: String,
    pf_token: Option<String>,
    tun_name: Option<String>,
    extra: Vec<SavedSysctl>,
}

/// One sysctl value to restore on teardown.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedSysctl {
    path: String,
    value: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
impl Snapshot {
    /// Read the snapshot, or a default one if it does not exist / cannot be parsed.
    fn load(path: &Path) -> Self {
        let mut snap = Self::default();
        let Ok(body) = fs::read_to_string(path) else {
            return snap;
        };
        for line in body.lines() {
            // Split on the last `=`: values are numbers or a pf token, while an
            // interface name inside a `sysctl:` path may itself contain one.
            if let Some((path, value)) = line
                .strip_prefix("sysctl:")
                .and_then(|rest| rest.rsplit_once('='))
            {
                snap.extra.push(SavedSysctl {
                    path: path.to_string(),
                    value: value.to_string(),
                });
                continue;
            }
            match line.split_once('=') {
                Some(("tun", v)) => snap.tun_name = Some(v.to_owned()),
                Some(("v4_set", v)) => snap.v4 = v.to_string(),
                Some(("v6", v)) => snap.v6 = v.to_string(),
                Some(("pf_token", v)) if !v.is_empty() => snap.pf_token = Some(v.to_string()),
                _ => {}
            }
        }
        snap
    }

    fn save(&self, path: &Path) -> Result<()> {
        let mut body = format!("v4_set={}\nv6={}\n", self.v4, self.v6);
        if let Some(tun) = &self.tun_name {
            body.push_str(&format!("tun={tun}\n"));
        }
        if let Some(token) = &self.pf_token {
            body.push_str(&format!("pf_token={token}\n"));
        }
        for saved in &self.extra {
            body.push_str(&format!("sysctl:{}={}\n", saved.path, saved.value));
        }
        crate::config::write_file(path, body.as_bytes(), false)
    }

    /// Turn IPv4 forwarding on for the lease pool, or put back what it was when
    /// we turned it on. `v4` is saved only at that moment and cleared once
    /// restored, so a host that never carried IPv4 keeps whatever Docker or
    /// libvirt set after the snapshot was first taken.
    fn set_v4_forwarding(&mut self, path: &Path, on: bool) -> Result<()> {
        if on {
            if self.v4.is_empty() {
                self.v4 = read_sysctl(V4_FORWARD);
                self.save(path)?;
            }
            write_sysctl(V4_FORWARD, "1")
        } else {
            if !self.v4.is_empty() {
                let _ = write_sysctl(V4_FORWARD, &self.v4);
                self.v4.clear();
                self.save(path)?;
            }
            Ok(())
        }
    }

    /// Put the forwarding sysctls back, skipping any we never managed to read.
    /// `extra` goes last, because writing `all/forwarding` resets every
    /// interface's own value and those have to land on top of it. An interface
    /// that has gone away since fails its write, which is ignored.
    fn restore_sysctls(&self) {
        for (name, value) in [(V4_FORWARD, &self.v4), (V6_FORWARD, &self.v6)] {
            if !value.is_empty() {
                let _ = write_sysctl(name, value);
            }
        }
        for saved in &self.extra {
            let _ = write_sysctl(&saved.path, &saved.value);
        }
    }
}

/// Where the pre-`enable` state is stashed so [`disable`] (and the panic hook) can
/// put it back.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn snapshot_path() -> Option<PathBuf> {
    crate::config::config_dir()
        .ok()
        .map(|d| d.join("exit-forward.snapshot"))
}

#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod forward_fw;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod host_cmd;
#[cfg(all(test, not(target_os = "linux")))]
const SERVER_TABLE: &str = "irohif_exit";
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod tor;
#[cfg(target_os = "linux")]
use linux::*;
#[cfg(target_os = "linux")]
pub use linux::{
    KernelCheck, check_kernel_state, disable, install_client_routing, reassert_forward_firewall,
    teardown_client_routing,
};

#[cfg(target_os = "macos")]
mod pf_client;
#[cfg(target_os = "macos")]
pub(crate) use pf_client::{
    ControlDnsServer, allow_control_dns, install_client_filter, remove_client_filter,
};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod pf;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use pf::*;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use pf::{add_client_ipv4, disable, remove_client_ipv4};
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(crate) use pf::{pf_load_anchor, pfctl};

/// No-op where we have no gateway implementation: there is no kernel state to undo.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
pub fn disable() {}

/// No-op off Linux. Only there does the client full tunnel leave state that can
/// outlive the process (policy rules and an nft table). The macOS client's state
/// dies with the daemon on its own: the split-default routes sit on the utun, which
/// the kernel destroys (routes included) when the owning fd closes, and the socket
/// pinning lives inside the process. So the panic hook, which calls this on every
/// platform, has nothing to do here.
#[cfg(not(target_os = "linux"))]
pub fn teardown_client_routing(_tun_name: Option<&str>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Teardown reads back what it installed. It must recognise its own rules and
    /// leave anything else at that pref alone: `ip rule del` matches on the keys
    /// given, so deleting somebody else's rule is a real possibility.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_our_own_source_rules_are_reclaimed() {
        let show = "\
0:\tfrom all lookup local
99:\tfrom 212.47.229.78 lookup main
99:\tfrom 2001:bc8:1234::1 lookup main
99:\tfrom 10.0.0.5 lookup 42
100:\tfrom all fwmark 0x7261 lookup main
102:\tfrom all lookup 29793
32766:\tfrom all lookup main
";
        assert_eq!(
            parse_source_rules(show),
            vec!["212.47.229.78".to_string(), "2001:bc8:1234::1".to_string()],
            "only `from <addr> lookup main` rules at pref 99 are ours"
        );
    }

    /// The rule that hands a co-resident VPN's destinations back to it, spelled
    /// out, and the sweep that reclaims the shape it replaced.
    ///
    /// `suppress_prefixlength 0` is what makes one rule cover every mirrored
    /// prefix: the lookup itself is the selector, matching the copies and
    /// suppressing our own default. Verified against a live kernel (iproute2
    /// 6.1.0) with a mirrored `172.20.0.0/16` and our default in the table: a
    /// packet to that prefix resolves to the foreign interface whether it is
    /// sourced from the physical address or carries our mark, an ordinary
    /// destination still takes the tunnel, and a marked one still bypasses it.
    /// What is pinned here is the spelling, because a `del` that omits any of it
    /// matches nothing and leaves the rule to stack on the next add.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_foreign_rule_is_spelled_the_same_way_twice() {
        assert_eq!(
            foreign_rule_args("-6", "add"),
            [
                "-6",
                "rule",
                "add",
                "table",
                EXIT_TABLE,
                "suppress_prefixlength",
                "0",
                "pref",
                PREF_FOREIGN,
            ]
        );
        // The del names the identical rule, differing in the verb alone.
        let add = foreign_rule_args("-4", "add");
        let del = foreign_rule_args("-4", "del");
        assert_eq!(add[2], "add");
        assert_eq!(del[2], "del");
        assert_eq!(add[3..], del[3..], "a del that names less matches nothing");

        // `suppress_prefixlength 0` is the whole mechanism, not decoration: it is
        // what excludes our own default from the lookup. Without it the rule sends
        // *everything* to the tunnel table at a preference above the bypasses.
        let spec = add.join(" ");
        assert!(spec.contains("suppress_prefixlength 0"), "{spec}");
        assert!(spec.contains(&format!("table {EXIT_TABLE}")), "{spec}");
    }

    /// A host that ran the per-prefix build keeps those rules across a binary
    /// swap, and nothing else looks at pref 98 any more.
    ///
    /// Kernel rules outlive the process and the panic hook `abort()`s, so this is
    /// a supported path rather than a corner. A stranded `to <prefix>` rule
    /// outlives the mirrored route it depends on; once the co-resident VPN drops
    /// that prefix, the rule sends those destinations to the tunnel default in the
    /// same table, which is the failure the single-rule form exists to prevent.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_old_per_prefix_rules_are_reclaimed_and_a_foreign_one_is_not() {
        let show = "\
0:\tfrom all lookup local
98:\tfrom all to fd7a:115c:a1e0::/48 lookup 29793
98:\tfrom all to 100.64.0.0/10 lookup corpvpn
98:\tfrom all lookup 29793 suppress_prefixlength 0
99:\tfrom 2a01:4f8:121:33c3::2 lookup main
5270:\tfrom all to 10.9.0.0/24 lookup 52
";
        assert_eq!(
            parse_strays(show),
            vec![
                "fd7a:115c:a1e0::/48".to_string(),
                // Matched by shape, not by table text: `ip rule show` prints the
                // name when /etc/iproute2/rt_tables maps our id, and reading that
                // as somebody else's rule is what left these behind before.
                "100.64.0.0/10".to_string(),
            ],
        );
        // The current rule has no `to`, so the sweep never touches it, and a rule
        // at another pref is not ours whatever its shape.
        assert!(!parse_strays(show).iter().any(|d| d == "10.9.0.0/24"));
    }

    /// A re-install must recognize its own catch-all and leave it standing.
    ///
    /// It is the only rule between tunnel-bound traffic and `main`, and the
    /// rebuild around it re-mirrors one route per foreign prefix, a separate `ip`
    /// process each, so tearing it down first leaks every packet out the physical
    /// uplink for as long as that takes. Recognizing it also has to be exact: a co-resident VPN's own
    /// catch-all has the identical shape and differs only in the preference, so a
    /// looser match would read someone else's rule as ours and skip installing
    /// one at all.
    #[cfg(target_os = "linux")]
    #[test]
    fn our_catch_all_is_recognized_and_a_foreign_one_is_not() {
        assert!(parse_catch_all("102:\tfrom all lookup 29793\n"));
        assert!(parse_catch_all(
            "0:\tfrom all lookup local\n102:\tfrom all lookup 29793\n5270:\tfrom all lookup 52\n"
        ));
        // Tailscale's catch-all: same shape, different pref.
        assert!(!parse_catch_all("5270:\tfrom all lookup 52\n"));
        // Our own table under a name, which is what `ip rule show` prints when
        // /etc/iproute2/rt_tables maps our id. Still ours: a false negative here
        // used to fail the install, and a failed install tears the tunnel down.
        assert!(parse_catch_all("102:\tfrom all lookup corpvpn\n"));
        // A selector makes it a different rule (this is the PREF_FOREIGN shape).
        assert!(!parse_catch_all(
            "102:\tfrom all to 10.0.0.0/8 lookup 29793\n"
        ));
        // Nothing installed at all, which is what a first install sees.
        assert!(!parse_catch_all(
            "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"
        ));
    }

    /// A tunnel pins only the families it carries, and says so whenever that
    /// changes.
    ///
    /// The pin is what keeps iroh's underlay out of the tunnel, so it is only
    /// wanted for a family the tunnel actually claimed. Pinning IPv4 in IPv6-only
    /// mode binds the whole IPv4 underlay to the physical interface and carves it
    /// out of the co-resident VPN that owns IPv4 on that host, which is the setup
    /// the mode exists to share with.
    ///
    /// The second half is the part that changed. `claims_v4` used to restate this
    /// node's mode, fixed for the daemon's lifetime, so reporting only the on/off
    /// flip was enough. It now follows the gateway's claim and moves under a live
    /// tunnel: a gateway that gains or loses an IPv6 uplink republishes and the
    /// re-apply arrives with a different value. Answering "nothing changed" there
    /// skips the rebind that applies `IP_BOUND_IF`, leaving IPv4 sockets unpinned
    /// for a tunnel that now carries IPv4 (iroh's own underlay then routes into
    /// the tunnel it is carrying), or pinned for one that no longer does.
    ///
    /// Sole owner of these process-wide statics, deliberately: a second test
    /// touching them races this one under cargo's thread pool, so new cases go
    /// here rather than in a test of their own.
    #[test]
    fn full_tunnel_state_reports_transitions() {
        set_full_tunnel(false);
        assert!(set_full_tunnel(true));
        assert!(full_tunnel_active());
        assert!(!set_full_tunnel(true));
        assert!(set_full_tunnel(false));
        assert!(!full_tunnel_active());
        assert!(!set_full_tunnel(false));
    }

    /// Pinning iroh to a tunnel interface puts its transport inside the tunnel it
    /// is carrying, which is worse than not pinning at all.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tunnel_is_never_a_pin_target() {
        assert_eq!(usable_pin_iface("en0".into()), Some("en0".into()));
        assert_eq!(usable_pin_iface("en12".into()), Some("en12".into()));
        assert_eq!(usable_pin_iface("utun7".into()), None);
        assert_eq!(usable_pin_iface("utun0".into()), None);
    }

    #[test]
    fn wildcard_allows_any_user() {
        let s = ExitServer::new();
        s.reload([("n", strs(&["*"]).as_slice())]);
        assert!(s.allows("n", &iroh::SecretKey::generate().public()));
        assert!(s.is_active());
    }

    #[test]
    fn specific_user_gated() {
        let allowed = iroh::SecretKey::generate().public();
        let other = iroh::SecretKey::generate().public();
        let s = ExitServer::new();
        s.reload([("n", strs(&[&allowed.to_string()]).as_slice())]);
        assert!(s.allows("n", &allowed));
        assert!(!s.allows("n", &other));
        // Unknown network is never an exit.
        assert!(!s.allows("other", &allowed));
    }

    #[test]
    fn empty_allow_is_not_active() {
        let s = ExitServer::new();
        s.reload([("n", [].as_slice())]);
        assert!(!s.is_active());
        assert!(!s.allows("n", &iroh::SecretKey::generate().public()));
    }

    #[test]
    fn only_globally_routable_destinations_transit() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(
                is_transitable(ip.parse().unwrap()),
                "{ip} is on the internet and should transit"
            );
        }
        for ip in [
            "169.254.169.254", // cloud instance metadata
            "192.168.1.1",     // LAN
            "10.0.0.1",        // LAN
            "172.16.0.1",      // LAN
            "127.0.0.1",       // loopback
            "0.0.0.0",         // unspecified
            "255.255.255.255", // broadcast
            "224.0.0.1",       // multicast
            "::1",             // v6 loopback
            "fe80::1",         // v6 link-local
            "fd00::1",         // v6 unique-local
            "ff02::1",         // v6 multicast
            "100.64.0.1",      // the overlay itself: routed to its peer, never transited
            "200::1",
        ] {
            assert!(
                !is_transitable(ip.parse().unwrap()),
                "{ip} is reachable only from inside the gateway and must not transit"
            );
        }
    }

    /// The pf rule text is the whole of the BSD gateway, and nothing in CI ever runs
    /// it: pin the syntax here so a typo shows up as a failing test rather than as a
    /// gateway that comes up and quietly NATs nothing.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn gateway_rules_masquerade_each_uplink_and_admit_only_replies() {
        assert_eq!(
            pf::gateway_rules("utun9", Some("en0"), Some("en1")),
            "nat on en0 inet from 10.65.0.0/16 to any -> (en0)\n\
             nat on en1 inet6 from 200::/7 to any -> (en1)\n\
             block drop in quick on ! utun9 inet to 10.65.0.0/16\n\
             block drop in quick on ! utun9 inet6 to 200::/7\n"
        );
        // No uplink is nothing to masquerade, not an error. The blocks stay.
        assert_eq!(
            pf::gateway_rules("utun9", None, None),
            "block drop in quick on ! utun9 inet to 10.65.0.0/16\n\
             block drop in quick on ! utun9 inet6 to 200::/7\n"
        );
    }

    /// A gateway's own IPv6 LAN is a *global* prefix, which is exactly why
    /// `is_transitable` cannot catch it: the v4 arm has `is_private()` and the v6
    /// arm has nothing equivalent. Both platforms' spellings are parsed here
    /// because neither command runs in CI.
    #[test]
    fn on_link_prefixes_are_read_from_either_platforms_interface_listing() {
        // Linux: `ip -o addr show`
        let linux = "2: eth0    inet6 2001:db8:1:2::5/64 scope global \\       valid_lft forever\n\
                     1: lo      inet6 ::1/128 scope host \\       valid_lft forever\n\
                     2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever\n\
                     3: tun0    inet6 200::5/7 scope global \\       valid_lft forever\n";
        assert_eq!(
            parse_host_interfaces(linux).on_link,
            vec![Ipv6Prefix {
                addr: "2001:db8:1:2::5".parse().unwrap(),
                len: 64
            }],
            "only the global LAN prefix: loopback, link-local and the overlay are \
             refused by is_transitable already, and /128 is a self address"
        );

        // BSD: `ifconfig -a`
        let bsd = "en0: flags=8863 mtu 1500\n\
                   \tinet6 fe80::aede:48ff:fe00:1122%en0 prefixlen 64 scopeid 0x4\n\
                   \tinet6 2001:db8:99::7 prefixlen 64 autoconf secured\n\
                   lo0: flags=8049 mtu 16384\n\
                   \tinet6 ::1 prefixlen 128\n";
        assert_eq!(
            parse_host_interfaces(bsd).on_link,
            vec![Ipv6Prefix {
                addr: "2001:db8:99::7".parse().unwrap(),
                len: 64
            }]
        );
    }

    /// The bound that matters: a misparse yielding a short prefix would refuse
    /// transit to most of the internet, which breaks the exit node outright. The
    /// parser fails toward keeping traffic flowing.
    #[test]
    fn an_implausibly_short_prefix_is_not_treated_as_on_link() {
        let absurd = "eth0 inet6 2000::1/3 scope global\n\
                      eth0 inet6 2001:db8::1/31 scope global\n";
        assert!(parse_host_interfaces(absurd).on_link.is_empty());
        // /32 is the documented lower bound and is kept.
        assert_eq!(
            parse_host_interfaces("eth0 inet6 2001:db8::1/32 x")
                .on_link
                .len(),
            1
        );
    }

    /// Containment, including the boundary a `/64` draws.
    #[test]
    fn an_on_link_prefix_contains_its_neighbours_and_nothing_else() {
        let server = ExitServer::new();
        server.set_on_link(
            parse_host_interfaces("eth0 inet6 2001:db8:1:2::5/64 scope global").on_link,
        );
        // The gateway's neighbours: reachable from the gateway, not "the internet".
        for neighbour in ["2001:db8:1:2::1", "2001:db8:1:2::dead:beef"] {
            assert!(
                server.is_on_link(neighbour.parse::<IpAddr>().unwrap()),
                "{neighbour} shares the gateway's /64"
            );
        }
        // One bit outside the /64, and ordinary internet destinations.
        for outside in [
            "2001:db8:1:3::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(
                !server.is_on_link(outside.parse::<IpAddr>().unwrap()),
                "{outside} is not on the gateway's link and must still transit"
            );
        }
        // IPv4 is never asked: `is_transitable` already refuses every private range.
        assert!(!server.is_on_link("192.168.1.1".parse().unwrap()));
        // A gateway that read nothing refuses nothing extra.
        assert!(!ExitServer::new().is_on_link("2001:db8:1:2::1".parse().unwrap()));
    }

    /// Both `has_v6_uplink` and the socket pin ask "is this a real uplink", and
    /// neither runs on Linux, so the shared predicate is pinned here. A gateway
    /// that answers `utun` to `route -n get -inet6 default` is reading its own
    /// client tunnel's `::/1` back, not an uplink it could masquerade onto.
    #[test]
    fn a_tunnel_interface_is_not_an_uplink() {
        for tun in ["utun0", "utun9", "tun0", "tun42"] {
            assert!(is_tunnel_iface(tun), "{tun} is a tunnel");
        }
        for phys in ["en0", "eth0", "bridge100", "wlan0", "lo0"] {
            assert!(!is_tunnel_iface(phys), "{phys} is a real interface");
        }
    }

    /// The client marks are OR'd in under a mask, only for traffic to this host,
    /// and the reply mark only goes onto packets nobody else marked.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_client_marks_never_clobber_another_tools_bits() {
        let script = client_nft_script("tun-irohif", &GuardExceptions::default());
        assert!(
            script.contains("fib daddr type local ct mark set ct mark | 0x7261"),
            "{script}"
        );
        assert!(
            script.contains("fib daddr type local meta mark set meta mark | 0x7261"),
            "{script}"
        );
        assert!(
            script.contains(
                "meta mark == 0 ct mark & 0x7261 == 0x7261 meta mark set meta mark | 0x7261"
            ),
            "{script}"
        );
        assert!(
            !script.contains("mark set 0x"),
            "no bare assignment: {script}"
        );
    }

    /// The guard only refuses new flows leaving outside the tunnel: replies,
    /// marked traffic, mid-flow TCP and the excepted ranges all pass first.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_client_guard_only_drops_new_flows_to_the_internet() {
        let local = GuardExceptions {
            v4: strs(&["10.0.0.0/8", "172.17.0.0/16"]),
            v6: strs(&["fc00::/7"]),
        };
        let script = client_nft_script("tun-irohif", &local);
        let guard = script
            .split("chain guard {")
            .nth(1)
            .and_then(|rest| rest.split("chain guard_output").next())
            .expect("the script has a guard chain");
        let order = [
            "oifname { \"lo\", \"tun-irohif\" } return",
            "ct direction reply return",
            "ip daddr { 10.0.0.0/8, 172.17.0.0/16 } return",
            "ip6 daddr { fc00::/7 } return",
            "tcp flags & (syn | ack) != syn return",
            "ct state new drop",
        ];
        let positions: Vec<usize> = order
            .iter()
            .map(|rule| {
                guard
                    .find(rule)
                    .unwrap_or_else(|| panic!("{rule}: {guard}"))
            })
            .collect();
        assert!(positions.is_sorted(), "{guard}");
        assert_eq!(script.matches("policy drop").count(), 0, "{script}");
        assert_eq!(script.matches("jump guard").count(), 2, "{script}");
    }

    /// The macOS guard blocks only new flows on the uplinks, after letting the
    /// non-internet ranges through, and has nothing to block without an uplink.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_pf_guard_blocks_new_flows_on_the_uplinks_only() {
        assert!(pf_client::guard_rules(&[]).is_empty());
        let rules = pf_client::guard_rules(&strs(&["en0", "en1"]));
        let pass = rules.find("pass out quick inet to { 0.0.0.0/8, 10.0.0.0/8");
        let block = rules.find("block drop out quick on { en0 en1 } proto tcp flags S/SA");
        assert!(pass.is_some() && block.is_some() && pass < block, "{rules}");
        assert!(!rules.contains("block drop out quick all"), "{rules}");
    }

    /// Routes in `main` and other tables become guard exceptions; our own TUN,
    /// our own table, `default` and typed routes do not.
    #[cfg(target_os = "linux")]
    #[test]
    fn routed_prefixes_skip_defaults_and_our_own_routes() {
        let show = "\
default via 192.0.2.1 dev eth0 proto dhcp metric 100
192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1
100.64.0.0/10 dev tailscale0 table 52
default dev tun-irohif table 29793
198.51.100.0/24 dev tun-irohif scope link
203.0.113.7 dev wg0 scope link
local 192.0.2.10 dev eth0 table local proto kernel scope host src 192.0.2.10
unreachable default metric 4294967295 table 29793
\tnexthop via 192.0.2.1 dev eth0 weight 1
";
        assert_eq!(
            parse_routed_prefixes(show, "tun-irohif"),
            strs(&[
                "192.0.2.0/24",
                "172.17.0.0/16",
                "100.64.0.0/10",
                "203.0.113.7/32"
            ])
        );
    }

    /// The TUN's IPv4 address must never get a "leave via main" source rule:
    /// tunnel traffic is sourced from it, so such a rule would send every exit
    /// flow straight out the physical uplink. It sits inside 10/8, which a host
    /// address on a LAN otherwise would.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_client_addresses_never_bypass_the_tunnel() {
        assert!(!is_bypass_source(IpAddr::V4(ipv4::LOCAL_CLIENT_ADDR)));
        assert!(!is_bypass_source(IpAddr::V4(ipv4::WIRE_CLIENT_ADDR)));
        assert!(is_bypass_source("10.64.0.3".parse().unwrap()));
        assert!(is_bypass_source("192.0.2.10".parse().unwrap()));
    }

    /// nft refuses a set with overlapping intervals, so covered prefixes and
    /// duplicates go, and the two families never cover each other.
    #[cfg(target_os = "linux")]
    #[test]
    fn merged_prefixes_do_not_overlap() {
        assert_eq!(
            merge_prefixes(strs(&[
                "10.0.0.0/8",
                "10.1.0.0/16",
                "192.168.1.0/24",
                "192.168.1.0/24",
                "0.0.0.0/8",
                "::/8",
                "fc00::/7",
                "fd00::/8",
            ])),
            strs(&[
                "10.0.0.0/8",
                "192.168.1.0/24",
                "0.0.0.0/8",
                "::/8",
                "fc00::/7"
            ])
        );
    }

    /// The bypass rule matches the mark under its mask, add and del alike, and the
    /// batch carries one command per line without the family.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_bypass_rule_is_masked_and_batched() {
        assert_eq!(
            bypass_rule_args("add"),
            strs(&[
                "rule",
                "add",
                "fwmark",
                "0x7261/0x7261",
                "table",
                "main",
                "pref",
                PREF_BYPASS
            ])
        );
        assert_eq!(bypass_rule_args("del")[1], "del");
        assert_eq!(
            batch_script(&[bypass_rule_args("add"), strs(&["rule", "del", "pref", "1"])]),
            "rule add fwmark 0x7261/0x7261 table main pref 100\nrule del pref 1\n"
        );
    }

    /// A JSON dump answers for itself; without one, the plain listing does,
    /// so an `nft` without JSON support does not read every table as gone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_table_check_without_json_falls_back_to_listing_it() {
        let json = r#"{"nftables":[{"table":{"family":"inet","name":"irohif-exit"}}]}"#;
        let never = || panic!("a readable dump needs no second run");
        assert!(nft_table_exists_with(Some(json), "irohif-exit", never));
        assert!(!nft_table_exists_with(Some(json), "other", never));
        for unreadable in [None, Some(""), Some("JSON support not compiled-in")] {
            assert!(nft_table_exists_with(unreadable, "irohif-exit", || true));
            assert!(!nft_table_exists_with(unreadable, "irohif-exit", || false));
        }
    }

    /// The gateway clamps the MSS of SYNs crossing the TUN in both directions,
    /// and the chain that does it filters nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_server_nft_ruleset_clamps_mss_on_the_tun() {
        let rules = server_nft_ruleset("tun-irohif");
        assert!(
            rules.contains("type filter hook forward priority mangle; policy accept;"),
            "{rules}"
        );
        for dir in ["iifname", "oifname"] {
            assert!(
                rules.contains(&format!(
                    "{dir} \"tun-irohif\" tcp flags & (syn | rst) == syn \
                     tcp option maxseg size > 1220 tcp option maxseg size set 1220"
                )),
                "{rules}"
            );
        }
        // The only drops are new inbound flows to clients; transit is untouched.
        let drops: Vec<_> = rules.lines().filter(|l| l.contains(" drop")).collect();
        assert_eq!(drops.len(), 2, "{rules}");
        assert!(
            drops.iter().all(|l| l
                .trim()
                .starts_with("iifname != \"tun-irohif\" oifname \"tun-irohif\"")
                && l.ends_with("ct direction original drop")),
            "{rules}"
        );
        assert!(!rules.contains("rt mtu"), "{rules}");
    }

    /// The periodic check sees a full rule set as intact, and a missing piece or
    /// an older build's unmasked bypass as broken.
    #[cfg(target_os = "linux")]
    #[test]
    fn client_rules_are_checked_for_every_piece() {
        let full = "\
0:\tfrom all lookup local
99:\tfrom 2001:db8::5 lookup main
100:\tfrom all fwmark 0x7261/0x7261 lookup main
101:\tfrom all lookup main suppress_prefixlength 0
102:\tfrom all lookup 29793
32766:\tfrom all lookup main
";
        assert!(client_rules_present(full));
        assert!(!client_rules_present(
            &full.replace("0x7261/0x7261", "0x7261")
        ));
        assert!(!client_rules_present(&full.replace("102:", "103:")));
        assert!(!client_rules_present(&full.replace(
            "101:\tfrom all lookup main suppress_prefixlength 0\n",
            ""
        )));
    }

    /// Only real interfaces at `accept_ra=1` are raised: not the templates, not
    /// loopback, not our TUN, not one already at 0 or 2, and not one that was
    /// already forwarding.
    #[cfg(target_os = "linux")]
    #[test]
    fn accept_ra_is_raised_only_where_forwarding_would_silence_it() {
        let current: Vec<(String, String)> = [
            ("all", "1"),
            ("default", "1"),
            ("lo", "1"),
            ("tun-irohif", "1"),
            ("eth0", "1"),
            ("eth1", "0"),
            ("wlan0", "2"),
            ("enp3s0", "1"),
        ]
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
        assert_eq!(
            ra_interfaces_to_raise(&current, "tun-irohif", &[]),
            ["eth0", "enp3s0"]
        );
        // An interface that was forwarding on its own already ignored RAs.
        assert_eq!(
            ra_interfaces_to_raise(&current, "tun-irohif", &["enp3s0".to_string()]),
            ["eth0"]
        );
    }

    /// The snapshot keeps its extra sysctls in order and still reads a file an
    /// older build wrote, which has none and whose `v4` irohif never set.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_snapshot_round_trips_extra_sysctls_and_reads_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exit-forward.snapshot");
        fs::write(&path, "v4=0\nv6=0\n").unwrap();
        let old = Snapshot::load(&path);
        assert_eq!((old.v4.as_str(), old.v6.as_str()), ("", "0"));
        assert!(old.extra.is_empty());

        let saved = |path: &str, value: &str| SavedSysctl {
            path: path.to_string(),
            value: value.to_string(),
        };
        let snap = Snapshot {
            v4: "0".into(),
            v6: "0".into(),
            pf_token: None,
            tun_name: None,
            extra: vec![
                saved("net/ipv6/conf/eth0/forwarding", "1"),
                saved("net/ipv6/conf/odd=name/accept_ra", "1"),
            ],
        };
        snap.save(&path).unwrap();
        let back = Snapshot::load(&path);
        assert_eq!(back.extra, snap.extra);
        assert_eq!((back.v4.as_str(), back.v6.as_str()), ("0", "0"));
    }

    /// The Linux twin of the above, and the same argument: `nft_load` never runs in
    /// CI either, so the ruleset text is pinned rather than exercised.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_server_nft_ruleset_masquerades_only_mesh_and_exit_addresses() {
        let rules = server_nft_ruleset("tun-irohif");
        assert!(
            rules.contains(
                "iifname \"tun-irohif\" ip6 saddr 200::/7 oifname != \"tun-irohif\" masquerade"
            ),
            "the overlay's own range is what a gateway masquerades: {rules}"
        );
        // The overlay routes no IPv4, so there is no `ip saddr` rule to write.
        assert!(!rules.contains("100.64.0.0/10"), "{rules}");
        assert!(rules.contains("ip saddr 10.65.0.0/16"), "{rules}");
    }

    #[test]
    fn host_address_parser_reads_ip_and_ifconfig_output() {
        // `ip -o addr show` (Linux)
        let linux = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 51.15.20.7/24 brd 51.15.20.255 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:bc8:710:d1::1/64 scope global \\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::1c:2ff:fe33:4455/64 scope link \\       valid_lft forever preferred_lft forever";
        let addrs = parse_host_interfaces(linux).addrs;
        assert!(addrs.contains(&"51.15.20.7".parse().unwrap()));
        assert!(addrs.contains(&"2001:bc8:710:d1::1".parse().unwrap()));
        assert!(addrs.contains(&"127.0.0.1".parse().unwrap()));

        // `ifconfig -a` (macOS/FreeBSD), including a zone-suffixed link-local.
        let mac = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 fe80::8aa:bbcc:ddee:ff00%en0 prefixlen 64 secured scopeid 0xb
\tinet6 2a01:cb00:11:2200:1:2:3:4 prefixlen 64 autoconf secured";
        let addrs = parse_host_interfaces(mac).addrs;
        assert!(addrs.contains(&"192.168.1.5".parse().unwrap()));
        assert!(addrs.contains(&"2a01:cb00:11:2200:1:2:3:4".parse().unwrap()));
        assert!(addrs.contains(&"fe80::8aa:bbcc:ddee:ff00".parse().unwrap()));
    }

    #[test]
    fn clear_drops_all_offers() {
        let s = ExitServer::new();
        s.reload([("n", strs(&["*"]).as_slice())]);
        s.clear();
        assert!(!s.is_active());
    }

    /// Every exit tunnel gets its own DNS upstreams, limited to the families it
    /// carries. The captured ones are never used under a tunnel: they can be
    /// LAN resolvers, or IPv6 servers a tunnel carrying only IPv4 cannot reach.
    #[test]
    fn every_exit_tunnel_overrides_dns_upstreams() {
        use crate::config::ServerOverride;
        use ExitFamilies::{Dual, V4, V6};

        // Both families, or IPv4 alone: the public IPv4 fallback.
        assert!(
            tunnel_upstreams(Dual, &ServerOverride::default())
                .iter()
                .all(SocketAddr::is_ipv4)
        );
        assert!(
            tunnel_upstreams(V4, &ServerOverride::default())
                .iter()
                .all(SocketAddr::is_ipv4)
        );

        // Nothing configured: the public fallback pair, on port 53.
        let got = tunnel_upstreams(V6, &ServerOverride::default());
        assert_eq!(
            got,
            PUBLIC_FALLBACK_DNS_V6
                .map(|ip| SocketAddr::from((ip, 53)))
                .to_vec()
        );

        // The operator's own IPv6 entries come first; their IPv4 ones are not
        // reachable through this tunnel and are left to `resolve_upstreams`.
        let augment = ServerOverride {
            servers: strs(&["2001:4860:4860::8844", "192.168.1.1"]),
            replace: false,
        };
        let got = tunnel_upstreams(V6, &augment);
        assert_eq!(got[0], "[2001:4860:4860::8844]:53".parse().unwrap());
        assert_eq!(got.len(), 1 + PUBLIC_FALLBACK_DNS_V6.len());

        // `replace` suppresses the fallback, exactly as it does for IPv4.
        let replace = ServerOverride {
            servers: strs(&["2001:4860:4860::8844"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &replace),
            vec!["[2001:4860:4860::8844]:53".parse::<SocketAddr>().unwrap()]
        );

        // Preserve explicit resolvers even when their family cannot be carried.
        // Those lookups fail closed instead of leaking to another resolver.
        let v4_only = ServerOverride {
            servers: strs(&["192.168.1.1"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &v4_only),
            vec!["192.168.1.1:53".parse::<SocketAddr>().unwrap()],
            "an explicit --replace list is not silently swapped for public resolvers"
        );

        // A LAN resolver cannot be reached through the exit. It is skipped
        // rather than tried, and timed out, before every public lookup.
        let lan = ServerOverride {
            servers: strs(&["192.168.1.1", "9.9.9.9"]),
            replace: false,
        };
        let got = tunnel_upstreams(V4, &lan);
        assert_eq!(got[0], "9.9.9.9:53".parse().unwrap());
        assert!(!got.contains(&"192.168.1.1:53".parse().unwrap()));
        let lan_replace = ServerOverride {
            replace: true,
            ..lan
        };
        assert_eq!(
            tunnel_upstreams(V4, &lan_replace),
            vec!["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );

        // Mixed: the IPv6 half is enough to keep everything inside the tunnel, so
        // the IPv4 entries are not needed and not used.
        let mixed = ServerOverride {
            servers: strs(&["192.168.1.1", "2001:4860:4860::8844"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &mixed),
            vec!["[2001:4860:4860::8844]:53".parse::<SocketAddr>().unwrap()]
        );

        // `replace` with nothing parseable in it: the fallback is all that is
        // left, and an empty override would forward nowhere at all.
        let junk = ServerOverride {
            servers: strs(&["not-an-address"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &junk).len(),
            PUBLIC_FALLBACK_DNS_V6.len()
        );
    }

    /// Our own resolver address is no upstream at all. Kept as the replacement,
    /// the resolver filters it out, the override comes up empty, and lookups go
    /// to the captured system resolvers around the exit.
    #[test]
    fn own_resolver_in_dns_upstreams_does_not_empty_the_tunnel_override() {
        use crate::config::ServerOverride;
        use ExitFamilies::{Dual, V4, V6};

        let own = ServerOverride {
            servers: strs(&["200::53"]),
            replace: true,
        };
        for carries in [V4, V6, Dual] {
            let got = tunnel_upstreams(carries, &own);
            assert!(!got.is_empty(), "{carries:?}: an empty override");
            assert!(
                got.iter()
                    .all(|a| a.ip() != IpAddr::V6(crate::dns::MAGIC_DNS_V6)),
                "{carries:?}: {got:?}"
            );
            assert!(
                got.iter().all(|a| carries.carries(a.ip())),
                "{carries:?}: {got:?}"
            );
        }
    }

    /// What the Tor rules are built from: every client's mesh address, and a lease
    /// address only when the IPv4 pool is on and can give it out.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_tor_sets_follow_the_ipv4_pool_and_skip_what_it_refuses() {
        let served = crate::membership::test_id(1);
        let refused = crate::membership::test_id(2);
        let mut clients = tor::TorClients::default();
        for client in [served, refused] {
            clients.set("home", client, true);
        }
        let both = clients.clients6();

        // Pool off: no IPv4 address at all, and the pool is never asked.
        let sets = tor_address_sets(
            &clients,
            false,
            |_: ipv4::Lease| -> std::result::Result<Ipv4Addr, ipv4::Error> {
                panic!("the pool is off; nothing should be reserved")
            },
        );
        assert!(sets.v4.is_empty());
        assert_eq!(sets.v6, both);
        assert!(sets.unreserved.is_empty());

        // A pool that takes one client and refuses the other: the refused one keeps
        // its IPv6 entry (so its IPv6 is still rejected) and gets no `clients4`
        // entry, which is closed: without a lease nothing translates its IPv4.
        let sets = tor_address_sets(&clients, true, |lease| {
            assert_eq!(lease.network, "home", "the lease belongs to the pair");
            if lease.peer == crate::membership::derive_ipv6(&served) {
                Ok(Ipv4Addr::new(10, 65, 0, 1))
            } else {
                Err(ipv4::Error::Exhausted)
            }
        });
        assert_eq!(sets.v4, BTreeSet::from([Ipv4Addr::new(10, 65, 0, 1)]));
        assert_eq!(sets.v6, both);
        assert_eq!(sets.unreserved.len(), 1);
        assert_eq!(sets.unreserved[0].0, refused);
        assert!(sets.unreserved[0].1.contains("exhausted"));

        // Both leased: both in the set, and no trouble to report.
        let sets = tor_address_sets(&clients, true, |lease| {
            Ok::<_, ipv4::Error>(if lease.peer == crate::membership::derive_ipv6(&served) {
                Ipv4Addr::new(10, 65, 0, 1)
            } else {
                Ipv4Addr::new(10, 65, 0, 2)
            })
        });
        assert_eq!(sets.v4.len(), 2);
        assert!(sets.unreserved.is_empty());
    }

    /// A gateway missing its Tor table is missing gateway state, but only while a
    /// client depends on it: a `nft flush ruleset` would otherwise leave the rules
    /// gone and nobody forwarding the clients that asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_tor_table_is_missing_gateway_state_only_while_it_is_owed() {
        let gateway = r#"{"nftables":[{"table":{"family":"inet","name":"irohif_exit"}}]}"#;
        let tor = r#"{"nftables":[{"table":{"family":"inet","name":"irohif_exit_tor"}}]}"#;
        let both = r#"{"nftables":[{"table":{"family":"inet","name":"irohif_exit"}},{"table":{"family":"inet","name":"irohif_exit_tor"}}]}"#;
        assert!(server_tables_intact(Some(both), false));
        assert!(server_tables_intact(Some(both), true));
        assert!(
            !server_tables_intact(Some(gateway), true),
            "a Tor client with no rules is missing state"
        );
        assert!(
            server_tables_intact(Some(gateway), false),
            "nobody asked for Tor"
        );
        // The gateway table is never optional.
        assert!(!server_tables_intact(Some(tor), false));
        assert!(!server_tables_intact(Some(tor), true));
    }

    /// A Tor client outlives the process that learned about it: the request is
    /// persisted, and a fresh `ExitServer` reads it back without applying anything
    /// (there is nothing forwarding yet).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_tor_client_is_persisted_and_read_back_by_a_fresh_gateway() {
        let config = crate::config::TestConfigDir::new();
        let client = crate::membership::test_id(3);
        let server = ExitServer::new();
        assert!(!server.is_active(), "nothing offers an exit here");
        assert!(!server.tor_expected());
        server
            .set_tor_client("ray0", "home", client, true)
            .expect("recording a client persists it");
        assert!(server.tor_expected());
        assert_eq!(server.tor_clients_on("home"), vec![client]);
        assert!(server.tor_clients_on("work").is_empty());
        assert!(
            config.dir.path().join(tor::TOR_CLIENTS_FILE).is_file(),
            "the set is on disk, not only in memory"
        );

        // A restart: the set is read on the first question about it, and what it
        // reads is what the rules will be rebuilt from.
        let restarted = ExitServer::new();
        assert!(
            restarted.tor_expected(),
            "the first question reads the file"
        );
        assert_eq!(restarted.tor_clients_on("home"), vec![client]);
        assert!(restarted.tor_expected());

        // Withdrawing it empties both, so a restart owes nothing.
        restarted
            .set_tor_client("ray0", "home", client, false)
            .expect("forgetting a client rewrites the file");
        assert!(!restarted.tor_expected());
        let after = ExitServer::new();
        assert!(after.tor_clients_on("home").is_empty());
        assert!(!after.tor_expected());
    }

    /// A file nobody can read is not an empty set: the clients in it may still be
    /// forwarding, so their rules stay expected until one of them re-announces and
    /// rewrites the file.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_tor_client_file_still_expects_clients() {
        let config = crate::config::TestConfigDir::new();
        let path = config.dir.path().join(tor::TOR_CLIENTS_FILE);
        let client = crate::membership::test_id(5);

        // A gateway that never had a client has no file, so it owes nothing.
        assert!(!ExitServer::new().tor_expected());

        std::fs::write(&path, b"not json").unwrap();
        // That first question is what reads the file, so a fresh daemon cannot
        // start out believing an unreadable set has no clients in it.
        let server = ExitServer::new();
        assert!(
            server.tor_expected(),
            "an unreadable set may have clients in it"
        );

        // A client's own re-announcement is the repair: the file is whole again,
        // and the set it leaves behind is the one the rules are built from.
        server
            .set_tor_client("ray0", "home", client, true)
            .expect("a request rewrites the file");
        assert!(server.tor_expected());
        assert_eq!(server.tor_clients_on("home"), vec![client]);
        assert!(ExitServer::new().tor_expected(), "the file reads back");

        // Withdrawing it leaves a readable empty set, so nothing is owed.
        server
            .set_tor_client("ray0", "home", client, false)
            .expect("forgetting a client rewrites the file");
        assert!(!server.tor_expected());
        assert!(!ExitServer::new().tor_expected());
    }

    /// A file nobody can read is not an empty set: nothing is invented from it, an
    /// apply refuses to touch the rules it may still be protecting, and the next
    /// request rewrites it from what that request knows.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_tor_client_file_refuses_an_apply_and_is_rewritten() {
        let config = crate::config::TestConfigDir::new();
        let path = config.dir.path().join(tor::TOR_CLIENTS_FILE);
        let client = crate::membership::test_id(4);
        std::fs::write(&path, b"not json").unwrap();

        let server = ExitServer::new();
        assert!(
            server.tor_clients_on("home").is_empty(),
            "no client is invented"
        );
        assert!(
            server.tor_expected(),
            "a set nobody can read may have clients, so their rules are owed"
        );
        // Refused before any `nft` runs, so this is a fair thing to assert in a
        // unit test: the kernel state stays exactly as it was.
        assert!(server.apply_tor("ray0", true, true).is_err());

        // The client's own re-announcement is the repair, and it leaves a file the
        // next start can read.
        server
            .set_tor_client("ray0", "home", client, true)
            .expect("a request rewrites the file");
        assert_eq!(server.tor_clients_on("home"), vec![client]);
        let restarted = ExitServer::new();
        assert_eq!(restarted.tor_clients_on("home"), vec![client]);
        assert!(restarted.tor_expected());
    }
}
