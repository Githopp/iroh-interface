//! Firewall IPC handlers for [`Daemon`]: per-device firewall rules and
//! coordinator-suggested rules. Split out of `daemon/mod.rs`.

use super::super::ipc_dispatch::save_global;
use super::super::*;

/// Persist firewall config to disk, logging (not failing) on a write error. The
/// in-memory `ArcSwap` already holds the new rules; a failed write only means
/// they won't survive a daemon restart.
fn save_firewall_warn(config: &firewall::FirewallConfig) {
    if let Err(e) = firewall::save_firewall(config) {
        tracing::warn!(error = %e, "failed to persist firewall config");
    }
}

impl NetworkRegistry {
    // -----------------------------------------------------------------------
    // Firewall handlers
    // -----------------------------------------------------------------------

    pub async fn firewall_add(
        &self,
        direction: firewall::Direction,
        action: firewall::Action,
        protocol: firewall::Protocol,
        port: Option<&str>,
        peer: Option<&str>,
        network: Option<&str>,
    ) -> OpResult<Done> {
        // A port spec may be a comma-separated list (e.g. `80,443` or
        // `22,8000-9000`): each item is its own range and becomes its own rule,
        // since a FirewallRule carries a single contiguous PortRange. `None` (no
        // --port) yields a single port-agnostic rule.
        let ports: Vec<Option<firewall::PortRange>> = match port {
            Some(s) => match firewall::parse_port_list(s) {
                Ok(ranges) => ranges.into_iter().map(Some).collect(),
                Err(e) => {
                    return op_err(e.to_string());
                }
            },
            None => vec![None],
        };
        // Resolve the peer to its **device** endpoint id (accepts hostname, mesh
        // IPv4/IPv6, short id, full endpoint id, or a paired user identity), then
        // normalize to the value the data plane actually compares against, which
        // differs by direction: inbound matches `device_user_map.resolve(...)`
        // (the peer's user identity for a paired/multi-device peer, else its
        // device id, so an `in` rule keyed on the user id matches every one of
        // that user's devices), while outbound matches the raw device id.
        let peer = match peer {
            Some(s) => match self.resolve_peer_flexible(s).await {
                Some(device_id) => {
                    let id = match direction {
                        firewall::Direction::In => self.device_user_map.resolve(&device_id),
                        firewall::Direction::Out => device_id,
                    };
                    firewall::PeerFilter::Identity(id)
                }
                None => {
                    return op_err(format!(
                        "unknown peer '{s}' (try a hostname, mesh IP, short id, or identity)"
                    ));
                }
            },
            None => firewall::PeerFilter::Any,
        };

        // The `network` field is a match filter, not a reference that must
        // resolve now: a rule scoped to a network this node hasn't joined yet
        // (or has temporarily left) is kept and simply never matches until the
        // node is on that network. We only warn on an unknown name so typos
        // are still surfaced without rejecting the rule.
        let unknown_network = network.filter(|net| !self.networks.contains_key(*net));
        if let Some(net) = unknown_network {
            tracing::warn!(network = %net, "firewall rule scoped to a network this node is not on");
        }
        self.edit_firewall(|config| {
            for port in ports.iter().cloned() {
                let rule = firewall::FirewallRule {
                    direction,
                    action,
                    protocol,
                    port,
                    peer: peer.clone(),
                    network: network.map(str::to_string),
                    origin: firewall::RuleOrigin::Local,
                };
                // A new rule supersedes a contradicting one with the *same selector*
                // (direction/proto/port/peer/network, ignoring action): drop the old
                // entry, then insert at the front so it wins under first-match. So
                // `deny in icmp` after the seeded `allow in icmp` makes deny prevail
                // (and re-adding `allow` flips it back) without leaving dead rules. A
                // narrower selector (e.g. `deny in icmp --peer X`) keeps the broader
                // rule and just layers ahead of it. With a comma list each range
                // inserts at the front, so they end up in reverse spec order; order
                // doesn't matter between same-action rules that differ only by port.
                config.rules.retain(|r| !firewall::same_selector(r, &rule));
                config.rules.insert(0, rule);
            }
        });
        let count = ports.len();
        let plural = if count == 1 { "rule" } else { "rules" };
        let message = match unknown_network {
            Some(net) => {
                format!("{count} {plural} added (note: not currently on network '{net}')")
            }
            None => format!("{count} {plural} added"),
        };
        Ok(Done(message))
    }

    pub fn firewall_remove(&self, index: usize) -> OpResult<Done> {
        // The bound is checked inside the edit: checked first, a concurrent
        // removal could shrink the list before this one ran.
        let removed = self.firewall.try_edit(
            |c| {
                let len = c.rules.len();
                if index >= len {
                    return Err(format!("index {index} out of range (have {len} rules)"));
                }
                c.rules.remove(index);
                Ok(())
            },
            save_firewall_warn,
        );
        removed.map_err(OpError::msg)?;
        Ok(Done("rule removed".to_string()))
    }

    pub fn firewall_show(&self) -> FirewallView {
        let config = self.firewall.get_config();
        FirewallView {
            default_inbound: config.default_inbound,
            default_outbound: config.default_outbound,
            reject: config.reject,
            disabled: config.disabled,
            rules: firewall::rule_views(&config.rules),
        }
    }

    /// `ray firewall test`: how the firewall would treat a new packet from or to
    /// `peer`. [`firewall::SharedFirewall::explain`] decides it from the inputs
    /// the data path would pass for that packet (`forward::spawn_peer_reader`
    /// inbound, `forward::prepare_datagrams` outbound). Read-only.
    pub(crate) async fn firewall_test(
        &self,
        peer: &str,
        direction: firewall::Direction,
        protocol: firewall::Protocol,
        port: Option<u16>,
        network: Option<&str>,
    ) -> IpcMessage {
        let device = match network {
            Some(net) if !self.networks.contains_key(net) => {
                return ipc_err(format!("network '{net}' not found"));
            }
            Some(net) => self.resolve_peer_in_network(net, peer),
            None => self.resolve_peer_flexible(peer).await,
        };
        let Some(device) = device else {
            return ipc_err(format!(
                "unknown peer '{peer}' (try a hostname, mesh IP, short id, or identity)"
            ));
        };
        let me = self.transport.endpoint.id();
        if device == me {
            return ipc_err(format!(
                "'{peer}' is this node; the firewall only checks traffic to and from peers"
            ));
        }
        let peer_ip = derive_ipv6(&device);
        let info =
            match firewall::probe_packet(direction, protocol, port, derive_ipv6(&me), peer_ip) {
                Ok(info) => info,
                Err(e) => return ipc_err(e.to_string()),
            };
        // The identity each direction's rules are keyed on: inbound sees a paired
        // device as its user identity, outbound sees the device (see `firewall_add`).
        let matched = match direction {
            firewall::Direction::In => self.device_user_map.resolve(&device),
            firewall::Direction::Out => device,
        };
        // A network-scoped rule asks whether we share the network with the peer,
        // which the data path answers from the live connection. An offline peer
        // has none, so answer for the networks it would share on connecting: the
        // ones whose roster lists it.
        let connected = self.peers.ipv6_for_id(&device).is_some();
        let shares = |net: &str| {
            if connected {
                self.peers.shares_network_v6(&peer_ip, net)
            } else {
                self.networks.get(net).is_some_and(|handle| {
                    handle
                        .state
                        .read()
                        .unwrap()
                        .group
                        .members
                        .is_member(&device)
                })
            }
        };
        let verdict = self.firewall.explain(direction, &info, &matched, shares);

        // Collected before filtering: `shares` reads `self.networks`, and holding
        // an iterator into a DashMap while reading it again can deadlock.
        let names: Vec<String> = self
            .networks
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        let networks = names.into_iter().filter(|net| shares(net)).collect();
        let peer_name = self
            .networks
            .iter()
            .find_map(|entry| {
                let state = entry.state.read().unwrap();
                state
                    .group
                    .members
                    .get(&device)
                    .and_then(|m| m.hostname.clone())
            })
            .unwrap_or_else(|| device.fmt_short().to_string());
        let (rule_index, rule) = match &verdict.decided_by {
            firewall::DecidedBy::Rule { index, rule } => {
                (Some(*index), Some(firewall::rule_view(rule)))
            }
            firewall::DecidedBy::Disabled | firewall::DecidedBy::Default => (None, None),
        };
        IpcMessage::FirewallTestResult {
            peer_name,
            identity: matched.fmt_short().to_string(),
            action: verdict.action,
            rule_index,
            rule,
            disabled: verdict.decided_by == firewall::DecidedBy::Disabled,
            reject: verdict.reject,
            return_traffic: verdict.return_traffic,
            networks,
            connected,
        }
    }

    /// Coordinator-only: replace a network's suggested firewall rules and
    /// republish the signed blob. Authority comes from holding the per-network
    /// secret key (so any admin granted the key can suggest). Suggestions are
    /// advisory on every network; each node queues or auto-accepts them.
    pub(crate) async fn firewall_suggest(
        self: &Arc<Self>,
        network: &str,
        suggestions: SuggestedFirewall,
    ) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let has_key = h.state.read().unwrap().network_secret_key.is_some();
        let (state, dht_notify) = (Arc::clone(&h.state), h.dht_notify.clone());
        drop(h);
        if !has_key {
            return ipc_err("only a coordinator (network key holder) can suggest firewall rules");
        }
        let count: usize = suggestions.len();
        {
            let mut s = state.write().unwrap();
            s.group.suggested_firewall = suggestions;
        }
        // The suggestions are live either way, and the publisher retries a
        // failed save, so still nudge members and apply them here.
        let saved =
            update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await;
        // Nudge connected members to reconverge from the freshly-published signed
        // record now, instead of waiting for the group poller. Like the
        // rename flow, this is a payload-free trigger, the suggestions still come
        // exclusively from the network-key-signed blob, never from this message.
        let net_pubkey = state.read().unwrap().network_public_key;
        broadcast_member_sync(self, net_pubkey, network, None).await;
        // The coordinator is the blob's source, so the group poller's hash
        // check (local == published) short-circuits and it never re-applies its
        // own authored suggestions. Materialize them here so the coordinator is
        // subject to its own rules like any other member (auto-take or queue).
        apply_suggested_firewall(
            &self.firewall,
            self.transport.endpoint.id(),
            network,
            &state,
        );
        let message = if saved {
            format!("published firewall suggestions for '{network}' ({count} subjects)")
        } else {
            format!(
                "set firewall suggestions for '{network}' ({count} subjects)\n{}",
                unsaved_snapshot_warning(network)
            )
        };
        IpcMessage::Ok { message }
    }

    pub(crate) fn firewall_suggestions(&self, network: &str) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let suggestions = h.state.read().unwrap().group.suggested_firewall.clone();
        IpcMessage::FirewallSuggestionsResponse { suggestions }
    }

    /// Materialized suggested rules awaiting manual review (`ray firewall
    /// pending`). Returns the rules as structured views; the CLI renders them as
    /// an interactive picker on a TTY or a static table otherwise.
    pub(crate) fn firewall_pending(&self, network: &str) -> OpResult<Vec<FirewallRuleView>> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let pending = h.state.read().unwrap().pending_suggestions.clone();
        Ok(firewall::rule_views(&pending))
    }

    /// Resolve individual queued suggestions from the interactive picker: install
    /// the rules whose view is in `accept`, drop both `accept`+`deny` from the
    /// queue, and persist. Matching is by view value so it's robust to queue
    /// reordering between fetch and resolve.
    pub(crate) fn firewall_resolve_suggestions(
        &self,
        network: &str,
        accept: &[FirewallRuleView],
        deny: &[FirewallRuleView],
    ) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let accept_set: HashSet<&FirewallRuleView> = accept.iter().collect();
        let deny_set: HashSet<&FirewallRuleView> = deny.iter().collect();

        // Partition the queue: keep the still-undecided rules; collect accepted.
        let mut accepted_rules = Vec::new();
        {
            let mut s = h.state.write().unwrap();
            let mut remaining = Vec::new();
            for rule in std::mem::take(&mut s.pending_suggestions) {
                let view = firewall::rule_view(&rule);
                if accept_set.contains(&view) {
                    accepted_rules.push(rule);
                } else if deny_set.contains(&view) {
                    // dropped
                } else {
                    remaining.push(rule);
                }
            }
            s.pending_suggestions = remaining;
        }

        let n_accept = accepted_rules.len();
        let n_deny = deny.len();
        if !accepted_rules.is_empty() {
            // Merge accepted rules into the network's existing installed set,
            // rather than replacing it, so earlier per-rule accepts survive.
            // Read and replace in one edit, so a concurrent one is not lost.
            self.edit_firewall(|c| {
                let mut existing: Vec<firewall::FirewallRule> = c
                    .rules
                    .iter()
                    .filter(
                        |r| matches!(&r.origin, firewall::RuleOrigin::Network(n) if n == network),
                    )
                    .cloned()
                    .collect();
                existing.extend(accepted_rules);
                // Dedup by selector, newest (accepted) wins, so accepting a rule
                // whose selector is already installed replaces it instead of
                // stacking a duplicate (and a re-suggested action flip supersedes
                // the old one).
                c.replace_network_rules(network, firewall::dedup_by_selector(existing));
            });
        }
        IpcMessage::Ok {
            message: format!(
                "accepted {n_accept}, denied {n_deny} suggested rules for '{network}'"
            ),
        }
    }

    /// Accept the queued suggested rules for a network: install them (replacing
    /// the prior `Network(net)` set), persist, and clear the queue.
    pub(crate) fn firewall_accept(&self, network: &str) -> OpResult<Done> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let rules = std::mem::take(&mut h.state.write().unwrap().pending_suggestions);
        drop(h);
        if rules.is_empty() {
            return op_err(format!("no pending suggested rules for '{network}'"));
        }
        let count = rules.len();
        self.firewall
            .replace_network_rules(network, rules, save_firewall_warn);
        Ok(Done(format!(
            "accepted {count} suggested rules from '{network}'"
        )))
    }

    /// Discard the queued suggested rules for a network without installing them.
    pub(crate) fn firewall_deny(&self, network: &str) -> OpResult<Done> {
        let Some(h) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not found"));
        };
        let mut s = h.state.write().unwrap();
        let count = s.pending_suggestions.len();
        s.pending_suggestions.clear();
        Ok(Done(format!(
            "discarded {count} pending suggested rules for '{network}'"
        )))
    }

    /// Re-materialize a network's coordinator-suggested rules under this node's
    /// current consent setting: with `net.auto-accept-firewall` on it installs
    /// the queued set, with it off it just (re)queues. Called after the setting
    /// is persisted so turning it on takes effect immediately rather than at the
    /// next suggestion.
    pub(crate) fn reapply_suggested_firewall(&self, network: &str) {
        if let Some(h) = self.networks.get(network) {
            apply_suggested_firewall(
                &self.firewall,
                self.transport.endpoint.id(),
                network,
                &h.state,
            );
        }
    }

    /// `ray firewall default allow|deny` flips the **inbound** default (the
    /// outbound default stays `Allow`, you always initiate freely). `allow`
    /// restores the old permissive inbound posture; `deny` is the secure default.
    /// Inbound ICMP-allow is a separate built-in default and is unaffected.
    pub fn firewall_default(&self, action: firewall::Action) -> OpResult<Done> {
        self.firewall_config_set(FirewallKey::DefaultIn, &action.to_string())
    }

    /// Read-modify-write the live firewall config and persist it (logging on
    /// write error), serialized with every other edit. See
    /// [`firewall::SharedFirewall::try_edit`].
    fn edit_firewall(&self, edit: impl FnOnce(&mut firewall::FirewallConfig)) {
        self.firewall.edit(edit, save_firewall_warn);
    }

    /// Apply one firewall settings key (`ray firewall on|off|reject|default`,
    /// or `ray config set firewall.*`).
    ///
    /// Hot-swaps rather than doing a load/mutate/save: the packet path reads the
    /// config from a lock-free `ArcSwap`, so the edit has to be swapped into it
    /// for `ray firewall off` to take effect now instead of at the next daemon
    /// restart. A rejected value never reaches the swap. Parsing and validation belong to
    /// the registry (`settings::apply_firewall`); this method owns the live swap,
    /// the persist, and the per-key confirmation message.
    pub(crate) fn firewall_config_set(&self, key: FirewallKey, value: &str) -> OpResult<Done> {
        let applied: Result<String> = self.firewall.try_edit(
            |config| {
                settings::apply_firewall(config, key, value)?;
                Ok(firewall_set_message(config, key))
            },
            save_firewall_warn,
        );
        applied.map(Done).map_err(|e| OpError::msg(e.to_string()))
    }

    /// Render one firewall settings key from the live config.
    pub(crate) fn firewall_config_get(&self, key: FirewallKey) -> IpcMessage {
        IpcMessage::ConfigValues {
            rows: self.firewall_config_rows(Some(key)),
        }
    }

    /// Firewall settings as `(key, value)` rows, read from the live config so a
    /// get agrees with what the packet path is enforcing. `None` renders every
    /// key, which is how the bare `ray config get` picks them up alongside the
    /// globals.
    pub(crate) fn firewall_config_rows(&self, key: Option<FirewallKey>) -> Vec<(String, String)> {
        let config = self.firewall.get_config();
        let keys: Vec<FirewallKey> = match key {
            Some(k) => vec![k],
            None => FirewallKey::ALL.to_vec(),
        };
        keys.into_iter()
            .map(|k| (k.name().to_string(), settings::render_firewall(&config, k)))
            .collect()
    }
}

impl Daemon {
    // Thin delegates so the `ray-mobile` FFI (which can only reach public
    // Daemon methods, not the pub(crate) registry) keeps its firewall
    // surface. The logic lives on NetworkRegistry.
    pub async fn firewall_add(
        &self,
        direction: firewall::Direction,
        action: firewall::Action,
        protocol: firewall::Protocol,
        port: Option<&str>,
        peer: Option<&str>,
        network: Option<&str>,
    ) -> OpResult<Done> {
        self.registry
            .firewall_add(direction, action, protocol, port, peer, network)
            .await
    }

    pub fn firewall_remove(&self, index: usize) -> OpResult<Done> {
        self.registry.firewall_remove(index)
    }

    pub fn firewall_show(&self) -> FirewallView {
        self.registry.firewall_show()
    }

    pub fn firewall_default(&self, action: firewall::Action) -> OpResult<Done> {
        self.registry.firewall_default(action)
    }

    pub fn firewall_default_outbound(&self, action: firewall::Action) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::DefaultOut, &action.to_string())
    }

    pub fn firewall_set_enabled(&self, enabled: bool) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::Enabled, if enabled { "on" } else { "off" })
    }

    pub fn firewall_set_reject(&self, reject: bool) -> OpResult<Done> {
        self.registry
            .firewall_config_set(FirewallKey::Reject, if reject { "on" } else { "off" })
    }

    pub fn firewall_pending_rules(&self, network: &str) -> OpResult<Vec<FirewallRuleView>> {
        self.registry.firewall_pending(network)
    }

    pub fn firewall_accept_suggestions(&self, network: &str) -> OpResult<Done> {
        self.registry.firewall_accept(network)
    }

    pub fn firewall_deny_suggestions(&self, network: &str) -> OpResult<Done> {
        self.registry.firewall_deny(network)
    }

    /// Write the `pf-passthrough` setting and make the live pf anchor follow it.
    ///
    /// Its own setter for the same reason `v4-bridge` has one, with more at
    /// stake: a write that waited for the next restart would leave the mesh dead
    /// for the rest of the session on a host whose other VPN is already
    /// default-denying.
    pub(crate) fn pf_passthrough_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let enabled = save_global(GlobalKey::PfPassthrough, value, false)?.pf_passthrough;
        // Reflect immediately if the data plane is up (else activate() loads it).
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        if self.active.load(Ordering::SeqCst) {
            if enabled {
                let tun = self.registry.tun_name.load().as_str().to_owned();
                if let Err(e) = crate::hostfw::install_tun_passthrough(&tun) {
                    return op_err(format!("failed to load the pf passthrough anchor: {e:#}"));
                }
            } else {
                crate::hostfw::remove_tun_passthrough();
            }
        }
        Ok(Done(format!(
            "pf passthrough {}. {}",
            if enabled { "on" } else { "off" },
            if enabled {
                "Mesh traffic is passed ahead of any other VPN's pf ruleset, so the \
                     mesh keeps working while that VPN is connected. Nothing leaves this \
                     host in the clear: the rule matches the mesh interface only, and what \
                     the daemon sends on is still routed by the table that VPN owns."
            } else {
                "Another VPN whose ruleset ends in a catch-all block will drop mesh \
                     traffic on this host while it is connected."
            }
        )))
    }

    /// The IPv4 listener bridge's setting and, while it runs, the address and
    /// ports it is bridging, read from the bridge itself.
    pub(crate) fn v4_bridge_show(&self) -> IpcMessage {
        let enabled = config::load().map(|c| c.v4_bridge).unwrap_or(true);
        let idle = ray_proto::ipc::V4BridgeView {
            enabled,
            running: false,
            host_v4: None,
            ports: Vec::new(),
            in_app_helper: false,
        };
        #[cfg(feature = "desktop")]
        let view = match self.v4_bridge.lock().unwrap().as_ref() {
            None => idle,
            Some(bridge) => match &bridge.state {
                Some(state) => ray_proto::ipc::V4BridgeView {
                    running: true,
                    host_v4: state.host_v4(),
                    ports: state.ports(),
                    ..idle
                },
                None => ray_proto::ipc::V4BridgeView {
                    running: true,
                    in_app_helper: true,
                    ..idle
                },
            },
        };
        #[cfg(not(feature = "desktop"))]
        let view = idle;
        IpcMessage::V4BridgeState(view)
    }

    /// Write the `v4-bridge` setting and make the running bridge follow it.
    ///
    /// A plain config write would leave the listeners up until the next restart,
    /// so this key gets its own setter.
    pub(crate) fn v4_bridge_config_set(self: &Arc<Self>, value: &str) -> OpResult<Done> {
        let enabled = save_global(GlobalKey::V4Bridge, value, false)?.v4_bridge;
        // Reflect immediately if the data plane is up (else activate() starts it).
        #[cfg(feature = "desktop")]
        if self.active.load(Ordering::SeqCst) {
            if enabled {
                self.start_v4_bridge();
            } else {
                self.stop_v4_bridge();
            }
        }
        Ok(Done(format!(
            "IPv4 listener bridge {}. {}",
            if enabled { "on" } else { "off" },
            if enabled {
                "A service listening on 0.0.0.0 now answers at this node's mesh \
                     address, for the peers the firewall allows. Services bound to \
                     127.0.0.1 are not bridged."
            } else {
                "Services that listen on IPv4 only are no longer reachable over \
                     the mesh."
            }
        )))
    }
}

/// The confirmation line for a firewall key, rendered from the config
/// as it stands after the write. Each key keeps the exact string its old handler
/// produced. Note the absence of the global keys' "Restart the daemon" clause:
/// these edits are live the moment the `ArcSwap` swap lands, so claiming
/// otherwise would be false.
fn firewall_set_message(config: &firewall::FirewallConfig, key: FirewallKey) -> String {
    match key {
        FirewallKey::Enabled if config.disabled => {
            "firewall off (all packets allowed on this device)".to_string()
        }
        FirewallKey::Enabled => "firewall on (enforcing rules and defaults)".to_string(),
        FirewallKey::Reject => format!(
            "fail-fast reject {}",
            if config.reject { "on" } else { "off" }
        ),
        FirewallKey::DefaultIn => format!("inbound default set to {}", config.default_inbound),
        FirewallKey::DefaultOut => format!("outbound default set to {}", config.default_outbound),
    }
}

#[cfg(test)]
mod firewall_message_tests {
    use super::*;

    /// Pinned byte-for-byte: these strings used to live in `firewall_reject`,
    /// `firewall_set_enabled` and `firewall_default`, and the settings-registry
    /// migration was not allowed to change what the user reads. See the matching
    /// test in `daemon::confirmation_message_tests` for the global keys.
    fn disabled(v: bool) -> firewall::FirewallConfig {
        firewall::FirewallConfig {
            disabled: v,
            ..Default::default()
        }
    }

    fn reject(v: bool) -> firewall::FirewallConfig {
        firewall::FirewallConfig {
            reject: v,
            ..Default::default()
        }
    }

    fn default_in(v: firewall::Action) -> firewall::FirewallConfig {
        firewall::FirewallConfig {
            default_inbound: v,
            ..Default::default()
        }
    }

    #[test]
    fn firewall_keys_keep_the_exact_wording_their_handlers_printed() {
        assert_eq!(
            firewall_set_message(&disabled(false), FirewallKey::Enabled),
            "firewall on (enforcing rules and defaults)"
        );
        assert_eq!(
            firewall_set_message(&disabled(true), FirewallKey::Enabled),
            "firewall off (all packets allowed on this device)"
        );

        assert_eq!(
            firewall_set_message(&reject(true), FirewallKey::Reject),
            "fail-fast reject on"
        );
        assert_eq!(
            firewall_set_message(&reject(false), FirewallKey::Reject),
            "fail-fast reject off"
        );

        assert_eq!(
            firewall_set_message(&default_in(firewall::Action::Deny), FirewallKey::DefaultIn),
            "inbound default set to deny"
        );
        assert_eq!(
            firewall_set_message(&default_in(firewall::Action::Allow), FirewallKey::DefaultIn),
            "inbound default set to allow"
        );
    }

    /// A firewall edit hot-swaps the `ArcSwap` the packet path reads, so it is
    /// in force before the reply is written. Telling the user to restart would
    /// be false, and would also mask a regression back to load/mutate/save.
    #[test]
    fn firewall_messages_never_claim_a_restart_is_needed() {
        let fw = firewall::FirewallConfig::default();
        for &key in FirewallKey::ALL {
            let msg = firewall_set_message(&fw, key);
            assert!(!msg.contains("Restart"), "{key}: {msg}");
        }
    }
}

#[cfg(test)]
mod edit_race_tests {
    use super::*;
    use crate::daemon::mesh::reconverge::apply_tests::MemberFixture;

    /// Concurrent removals of the same index each see the list as it is when
    /// they run. The bound used to be checked before the edit, so two removals
    /// of the last rule both passed it and the second panicked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn concurrent_removals_check_the_index_they_remove() {
        const RULES: usize = 4;
        const REMOVALS: usize = 16;
        let fx = MemberFixture::start().await;
        let registry = Arc::clone(&fx.daemon.registry);
        registry.firewall.update(firewall::FirewallConfig {
            rules: vec![firewall::default_icmp_rule(); RULES],
            ..firewall::FirewallConfig::default()
        });
        let start = std::sync::Barrier::new(REMOVALS);
        let removed = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..REMOVALS)
                .map(|_| {
                    let (registry, start) = (&registry, &start);
                    scope.spawn(move || {
                        start.wait();
                        registry.firewall_remove(0).is_ok()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().expect("a removal must not panic"))
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(removed, RULES);
        assert!(registry.firewall.get_config().rules.is_empty());
        fx.finish().await;
    }
}
