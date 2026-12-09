//! Tor egress: carrying one exit-node client's internet traffic through the
//! gateway's local Tor client.
//!
//! A client asks its gateway for this with `ControlMsg::ExitTor { enabled }`, which
//! it re-sends every 30 seconds so a gateway that restarted, or missed the frame,
//! learns it again. What the gateway keeps is a *set* of such clients
//! ([`TorClients`]), persisted in [`TOR_CLIENTS_FILE`] so a restart re-applies the
//! rules before forwarding comes back up and cannot leak in between. Membership is
//! a (network, identity) pair: the same identity on two networks is two clients,
//! and a client's lease belongs to the pair. A client that never asked is
//! untouched; it keeps the ordinary masqueraded transit of
//! [`super::linux::server_nft_ruleset`].
//!
//! The translation is IPv4-only and fails closed. Tor's `TransPort` and `DNSPort`
//! listen on loopback (`127.0.0.1:9040` and `127.0.0.1:9053`), so a Tor client's
//! packets are DNAT'ed there as they enter the gateway: UDP to port 53 to the
//! DNSPort, since resolving a name with the gateway's own resolver would both leak
//! the query off-Tor and hand the client an answer for a circuit it is not using;
//! TCP on any port to the TransPort. Tor carries neither UDP nor ICMP, so every
//! other packet from such a client is rejected with `icmpx admin-prohibited`
//! instead of being left to the ordinary forwarding path: a drop would hang until
//! the TCP timeout, and an accept would send the traffic around Tor entirely.
//!
//! The reject covers IPv6 as well. A client's IPv4 packets carry its lease
//! address on the gateway's TUN (see [`super::ipv4`]), but its IPv6 packets carry
//! its own mesh address and there is no per-client IPv6 NAT to translate, so its
//! IPv6 transit out the uplink would leave directly. Only packets to another mesh
//! address (the overlay itself, which Tor is not for) pass.
//!
//! DNAT to a loopback address does not work for packets that arrive on a TUN by
//! default: routing to `127.0.0.0/8` from a non-loopback interface is a martian
//! route, and the kernel drops it. [`super::linux::set_route_localnet`] raises
//! `net.ipv4.conf.<tun>.route_localnet` while any Tor client exists for exactly
//! that reason; without it the redirect would silently black-hole every flow it
//! matched.
//!
//! The rules live in their own table, [`TOR_TABLE`], reset and rebuilt wholesale
//! like the gateway and client tables, so applying the current set is idempotent
//! and never disturbs the forwarding and masquerade table next to it. An empty set
//! leaves only the reset: the table goes away.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context as _, Result};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use super::V6_OVERLAY;
use super::linux::drop_table;

/// The gateway's Tor `TransPort`: every TCP flow of a Tor client is DNAT'ed here.
pub const TOR_TRANS_PORT: u16 = 9040;

/// The gateway's Tor `DNSPort`: a Tor client's port-53 UDP packets are DNAT'ed
/// here, so names are resolved over the same Tor client as its TCP flows.
pub const TOR_DNS_PORT: u16 = 9053;

/// The nftables table holding the per-client Tor rules, one of the tables we own.
pub const TOR_TABLE: &str = "rayfish_exit_tor";

/// The file name the Tor client set is persisted under, in the config dir.
pub const TOR_CLIENTS_FILE: &str = "exit-tor-clients.json";

/// Where Tor's `TransPort` and `DNSPort` listen.
const TOR_LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The nftables script for the current Tor client set: the reset of
/// [`TOR_TABLE`], then the table that redirects those clients into the local Tor
/// client and rejects everything Tor cannot carry.
///
/// `tun` is the gateway's TUN (the `iifname` that keeps the rules to forwarded
/// client traffic; nothing this host originates matches), `clients4` their lease
/// addresses on that TUN and `clients6` their mesh addresses. Both sets are named,
/// so a set stays one rule each however many clients join.
///
/// The DNAT rules sit in a `prerouting` nat chain, ahead of the filter hook, so a
/// redirected flow never reaches the forward hook; the reject in the `forward`
/// chain therefore only sees what is left, which is exactly the traffic Tor cannot
/// carry. The DNS redirect is written before the TCP one so the port-53 exception
/// is read first.
///
/// Applying the same set twice is idempotent, and an empty pair of sets leaves
/// only the reset (nft rejects a set with an empty `elements` brace).
pub fn tor_nft_ruleset(
    tun: &str,
    clients4: &BTreeSet<Ipv4Addr>,
    clients6: &BTreeSet<Ipv6Addr>,
) -> String {
    if clients4.is_empty() && clients6.is_empty() {
        return drop_table(TOR_TABLE);
    }
    format!(
        "{reset}\
         table inet {t} {{\n\
         {set4}\
         {set6}\
         \tchain prerouting {{\n\
         \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
         \t\tiifname \"{tun}\" ip saddr @clients4 udp dport 53 dnat ip to {host}:{dns}\n\
         \t\tiifname \"{tun}\" ip saddr @clients4 meta l4proto tcp dnat ip to {host}:{trans}\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         \t\tiifname \"{tun}\" ip saddr @clients4 reject with icmpx admin-prohibited\n\
         \t\tiifname \"{tun}\" ip6 saddr @clients6 ip6 daddr != {overlay} reject with icmpx admin-prohibited\n\
         \t}}\n\
         }}\n",
        reset = drop_table(TOR_TABLE),
        t = TOR_TABLE,
        set4 = client_set("clients4", "ipv4_addr", clients4),
        set6 = client_set("clients6", "ipv6_addr", clients6),
        tun = tun,
        host = TOR_LOOPBACK,
        dns = TOR_DNS_PORT,
        trans = TOR_TRANS_PORT,
        overlay = V6_OVERLAY,
    )
}

/// One nft `set` block, indented like the rest of the ruleset and ordered by the
/// set itself, so the same clients always produce the same script.
///
/// An empty set has no `elements` line at all: `elements = { }` is a syntax error
/// in nft, not an empty set.
fn client_set<T: std::fmt::Display>(name: &str, kind: &str, members: &BTreeSet<T>) -> String {
    let elements = if members.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = members.iter().map(|member| member.to_string()).collect();
        format!("\t\telements = {{ {} }}\n", list.join(", "))
    };
    format!("\tset {name} {{\n\t\ttype {kind};\n{elements}\t}}\n")
}

/// One persisted client: an identity that asked for Tor egress on one network.
/// The network is part of the key, since a lease and an exit selection are both
/// per network.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct TorClient {
    network: String,
    client: EndpointId,
}

/// The clients that asked this gateway to carry their traffic through its Tor
/// client, persisted so a restart re-applies the kernel state before forwarding is
/// back on.
///
/// Ordered by (network, identity), which is also the order the file stores them
/// in: two runs holding the same set write byte-identical files, and a diff of the
/// file shows only clients that actually joined or left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TorClients {
    clients: BTreeSet<TorClient>,
}

impl TorClients {
    /// Read the set back from `path`. A missing file is an empty set: a gateway
    /// that never had a Tor client. An unreadable or malformed one is an error, not
    /// an empty set, because silently forgetting a client would send its traffic
    /// out directly while it still believes it is on Tor.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let clients: Vec<TorClient> = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", path.display()))?;
        Ok(Self {
            clients: clients.into_iter().collect(),
        })
    }

    /// Replace `path` with this set, atomically, and fsync it. The caller saves
    /// before it applies the rules, so a crash between the two leaves a file that
    /// re-applies the same state on the next start.
    pub fn save(&self, path: &Path) -> Result<()> {
        let clients: Vec<&TorClient> = self.clients.iter().collect();
        let bytes = serde_json::to_vec(&clients).context("encoding the Tor client set")?;
        crate::config::write_file(path, &bytes, false)
    }

    /// Record (`enabled`) or forget a client. True when the set changed, so a
    /// re-announcement every 30 seconds costs nothing: no write, no new ruleset.
    pub fn set(&mut self, network: &str, client: EndpointId, enabled: bool) -> bool {
        let entry = TorClient {
            network: network.to_owned(),
            client,
        };
        if enabled {
            self.clients.insert(entry)
        } else {
            self.clients.remove(&entry)
        }
    }

    /// Forget every client of a network that is no longer live (`live` holds the
    /// networks this gateway currently serves). True when the set changed.
    ///
    /// No caller yet: nothing prunes the set today, because a client of a network
    /// this gateway stopped serving cannot reach it for transit either.
    #[allow(dead_code)]
    pub fn retain_networks(&mut self, live: &[&str]) -> bool {
        let before = self.clients.len();
        self.clients
            .retain(|entry| live.contains(&entry.network.as_str()));
        self.clients.len() != before
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// Every (network, identity) pair, in set order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, EndpointId)> {
        self.clients
            .iter()
            .map(|entry| (entry.network.as_str(), entry.client))
    }

    /// The clients' mesh addresses, as the `clients6` set of [`tor_nft_ruleset`]
    /// wants them. One identity on two networks is one address.
    pub fn clients6(&self) -> BTreeSet<Ipv6Addr> {
        self.iter()
            .map(|(_, client)| crate::membership::derive_ipv6(&client))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{derive_ipv6, test_id};

    fn v4(addr: &str) -> Ipv4Addr {
        addr.parse().unwrap()
    }

    fn v6(addr: &str) -> Ipv6Addr {
        addr.parse().unwrap()
    }

    /// The lines of one `set` block, without its closing brace. Fails when the
    /// block is missing entirely, so a rewritten ruleset cannot pass by omission.
    fn set_block<'a>(ruleset: &'a str, name: &str) -> Vec<&'a str> {
        let head = format!("\tset {name} {{");
        let mut lines = ruleset.lines().skip_while(|line| *line != head);
        assert!(lines.next().is_some(), "no `{head}` in:\n{ruleset}");
        lines.take_while(|line| *line != "\t}").collect()
    }

    /// What one Tor client's traffic becomes: DNS into the DNSPort, TCP into the
    /// TransPort, and a reject for everything Tor cannot carry, in both families.
    #[test]
    fn a_tor_client_is_redirected_into_tor_and_anything_else_rejected() {
        let clients4 = BTreeSet::from([v4("10.65.0.1")]);
        let clients6 = BTreeSet::from([v6("200::1")]);
        let ruleset = tor_nft_ruleset("ray0", &clients4, &clients6);
        let lines: Vec<&str> = ruleset.lines().collect();
        let at = |line: &str| {
            lines.iter().position(|l| *l == line).unwrap_or_else(|| {
                panic!("no `{line}` in:\n{ruleset}");
            })
        };
        let dns = "\t\tiifname \"ray0\" ip saddr @clients4 udp dport 53 dnat ip to 127.0.0.1:9053";
        let trans =
            "\t\tiifname \"ray0\" ip saddr @clients4 meta l4proto tcp dnat ip to 127.0.0.1:9040";
        let reject4 = "\t\tiifname \"ray0\" ip saddr @clients4 reject with icmpx admin-prohibited";
        let reject6 = "\t\tiifname \"ray0\" ip6 saddr @clients6 ip6 daddr != 200::/7 reject with icmpx admin-prohibited";
        for rule in [dns, trans, reject4, reject6] {
            at(rule);
        }
        assert!(
            at(dns) < at(trans),
            "the DNS redirect is read before the TCP one:\n{ruleset}"
        );
        assert_eq!(
            &lines[..4],
            [
                "table inet rayfish_exit_tor",
                "delete table inet rayfish_exit_tor",
                "table inet rayfish_exit_tor {",
                "\tset clients4 {",
            ],
            "the reset comes first, then the table"
        );
        assert_eq!(
            set_block(&ruleset, "clients4"),
            ["\t\ttype ipv4_addr;", "\t\telements = { 10.65.0.1 }"]
        );
        assert_eq!(
            set_block(&ruleset, "clients6"),
            ["\t\ttype ipv6_addr;", "\t\telements = { 200::1 }"]
        );
        // Both hooks the rules depend on, and the policy that keeps the rest of
        // the host's forwarding alone.
        for chain in [
            "\tchain prerouting {",
            "\t\ttype nat hook prerouting priority dstnat; policy accept;",
            "\tchain forward {",
            "\t\ttype filter hook forward priority filter; policy accept;",
        ] {
            at(chain);
        }
        assert!(ruleset.ends_with("\t}\n}\n"), "{ruleset}");
    }

    /// More than one client of a family is one rule and one set, ordered.
    #[test]
    fn a_set_carries_every_client_and_order_does_not_depend_on_the_caller() {
        let clients4 = BTreeSet::from([v4("10.65.0.3"), v4("10.65.0.1")]);
        let ruleset = tor_nft_ruleset("ray0", &clients4, &BTreeSet::new());
        assert_eq!(
            set_block(&ruleset, "clients4"),
            [
                "\t\ttype ipv4_addr;",
                "\t\telements = { 10.65.0.1, 10.65.0.3 }"
            ]
        );
        assert_eq!(
            ruleset.matches("@clients4").count(),
            3,
            "one DNS redirect, one TCP redirect, one reject:\n{ruleset}"
        );
    }

    /// No client at all leaves no table behind: the reset on its own is what makes
    /// the last client's rules disappear.
    #[test]
    fn an_empty_client_set_leaves_only_the_reset() {
        let ruleset = tor_nft_ruleset("ray0", &BTreeSet::new(), &BTreeSet::new());
        assert_eq!(ruleset, drop_table(TOR_TABLE));
        assert_eq!(
            ruleset,
            "table inet rayfish_exit_tor\ndelete table inet rayfish_exit_tor\n"
        );
        assert!(!ruleset.contains("table inet rayfish_exit_tor {"));
    }

    /// An IPv6-only set still has a `clients4` set: the rules name it, and nft
    /// needs the symbol to exist. It just has no `elements` line, which nft would
    /// reject.
    #[test]
    fn a_v6_only_set_has_an_empty_v4_set_without_an_elements_line() {
        let clients6 = BTreeSet::from([v6("200::1")]);
        let ruleset = tor_nft_ruleset("ray0", &BTreeSet::new(), &clients6);
        assert_eq!(set_block(&ruleset, "clients4"), ["\t\ttype ipv4_addr;"]);
        assert_eq!(
            set_block(&ruleset, "clients6"),
            ["\t\ttype ipv6_addr;", "\t\telements = { 200::1 }"]
        );
        assert!(!ruleset.contains("elements = { }"));
        assert!(
            ruleset.contains("\t\tiifname \"ray0\" ip saddr @clients4 reject"),
            "the empty set is still a valid match:\n{ruleset}"
        );
        // The script is still structurally whole.
        assert_eq!(ruleset.matches('{').count(), ruleset.matches('}').count());
        assert!(ruleset.ends_with("\t}\n}\n"), "{ruleset}");
    }

    #[test]
    fn setting_and_unsetting_a_client_reports_only_changes() {
        let mut clients = TorClients::default();
        let client = test_id(1);
        assert!(clients.is_empty());
        assert!(clients.set("home", client, true));
        assert!(!clients.is_empty());
        assert!(!clients.set("home", client, true), "already recorded");
        // The network is part of the key: the same identity on another network is
        // another client.
        assert!(clients.set("work", client, true));
        assert_eq!(clients.iter().count(), 2);
        assert!(clients.set("home", client, false));
        assert!(!clients.set("home", client, false), "already gone");
        assert_eq!(clients.iter().collect::<Vec<_>>(), [("work", client)]);
    }

    #[test]
    fn the_set_round_trips_through_a_sorted_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOR_CLIENTS_FILE);
        let mut clients = TorClients::default();
        clients.set("work", test_id(1), true);
        clients.set("home", test_id(2), true);
        clients.set("home", test_id(1), true);
        clients.save(&path).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!(
                "[{{\"network\":\"home\",\"client\":\"{}\"}},\
                 {{\"network\":\"home\",\"client\":\"{}\"}},\
                 {{\"network\":\"work\",\"client\":\"{}\"}}]",
                // Network first, then the identity's own bytes: the two ids are
                // written in that order, not in the order they were added.
                test_id(2),
                test_id(1),
                test_id(1),
            ),
            "a sorted list of named pairs, written in one line"
        );
        assert_eq!(TorClients::load(&path).unwrap(), clients);
        // Saving an empty set leaves a readable empty list, which loads back empty.
        TorClients::default().save(&path).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "[]",
            "an emptied set is an empty list"
        );
        assert_eq!(TorClients::load(&path).unwrap(), TorClients::default());
    }

    /// A gateway that never had a Tor client has no file. A file it cannot use is
    /// an error: an empty set would quietly drop those clients to direct egress.
    #[test]
    fn a_missing_file_is_empty_and_a_malformed_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOR_CLIENTS_FILE);
        assert_eq!(TorClients::load(&path).unwrap(), TorClients::default());
        for malformed in [
            b"not json".as_slice(),
            br#"[{"network":"home"}]"#.as_slice(),
            br#"[{"network":"home","client":"nope"}]"#.as_slice(),
            br#"{"network":"home","client":"200::1"}"#.as_slice(),
        ] {
            fs::write(&path, malformed).unwrap();
            assert!(
                TorClients::load(&path).is_err(),
                "{}",
                String::from_utf8_lossy(malformed)
            );
        }
    }

    #[test]
    fn networks_that_are_no_longer_live_are_forgotten() {
        let mut clients = TorClients::default();
        clients.set("home", test_id(1), true);
        clients.set("work", test_id(2), true);
        assert!(!clients.retain_networks(&["home", "work"]));
        assert!(clients.retain_networks(&["work"]));
        assert_eq!(clients.iter().collect::<Vec<_>>(), [("work", test_id(2))]);
        assert!(!clients.retain_networks(&["work"]), "already retained");
        assert!(clients.retain_networks(&[]));
        assert!(clients.is_empty());
    }

    #[test]
    fn the_addresses_are_the_ones_each_identity_derives() {
        let mut clients = TorClients::default();
        clients.set("home", test_id(1), true);
        clients.set("other", test_id(1), true);
        assert_eq!(
            clients.clients6(),
            BTreeSet::from([derive_ipv6(&test_id(1))]),
            "one identity on two networks is one address"
        );
        clients.set("home", test_id(2), true);
        assert_eq!(
            clients.clients6(),
            BTreeSet::from([derive_ipv6(&test_id(1)), derive_ipv6(&test_id(2))])
        );
    }
}
