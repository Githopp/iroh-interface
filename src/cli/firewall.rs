//! CLI firewall handlers and their parsers/renderers.

use std::collections::{BTreeSet, HashSet};
use std::io::IsTerminal;

use crate::*;
use firewall::Action;
use ipc::{FirewallKey, GlobalKey, NetworkKey, NodeKey, NodeStatus};

#[derive(serde::Serialize)]
struct FirewallStateOutput<'a> {
    default_inbound: Action,
    default_outbound: Action,
    reject: bool,
    disabled: bool,
    rules: &'a [ipc::FirewallRuleView],
}

impl DisplayOut for FirewallStateOutput<'_> {
    fn print_human(&self) {
        print!(
            "{}",
            render_firewall_rules(
                Some((self.default_inbound, self.default_outbound)),
                self.reject,
                self.disabled,
                self.rules,
            )
        );
    }
}

#[derive(serde::Serialize)]
struct FirewallAutoAcceptOutput {
    enabled: bool,
}

impl DisplayOut for FirewallAutoAcceptOutput {
    fn print_human(&self) {
        println!(
            "auto-accept-firewall = {}",
            if self.enabled { "on" } else { "off" }
        );
    }
}

#[derive(serde::Serialize)]
struct SshNetworkOutput<'a> {
    network: &'a str,
    allow: &'a [ipc::SshAllowView],
}

#[derive(serde::Serialize)]
struct SshStateOutput<'a> {
    enabled: bool,
    port: u16,
    networks: Vec<SshNetworkOutput<'a>>,
}

impl DisplayOut for SshStateOutput<'_> {
    fn print_human(&self) {
        println!(
            "mesh SSH: {} (port {})",
            if self.enabled { "on" } else { "off" },
            self.port
        );
        if self.networks.is_empty() {
            println!("  (no SSH allow rules)");
            return;
        }
        for network in &self.networks {
            let entries: Vec<String> = network
                .allow
                .iter()
                .map(|rule| {
                    let peer = if rule.peer == "*" || rule.peer.len() <= 12 {
                        rule.peer.clone()
                    } else {
                        format!("{}…", &rule.peer[..12])
                    };
                    // Empty users permits the non-root default; `*` includes root.
                    let users = if rule.users.is_empty() {
                        "any non-root user".to_string()
                    } else if rule.users.iter().any(|user| user == "*") {
                        "any user".to_string()
                    } else {
                        rule.users.join(",")
                    };
                    format!("{peer} → {users}")
                })
                .collect();
            println!("  {}: {}", network.network, entries.join("; "));
        }
        // Rules on an off server do not affect mesh traffic.
        if !self.enabled {
            println!("\nThese rules are not in effect: mesh SSH is off.");
            println!("Start the server with `ray ssh on`.");
            return;
        }
        println!("\nSelf-SSH permits your local account; root may select any account.");
    }
}

#[derive(serde::Serialize)]
struct PendingFirewallOutput<'a> {
    network: &'a str,
    rules: &'a [ipc::FirewallRuleView],
}

impl DisplayOut for PendingFirewallOutput<'_> {
    fn print_human(&self) {
        if self.rules.is_empty() {
            println!("\n  {}\n", style::faint("no pending suggested rules"));
        } else {
            print!("{}", render_firewall_rules(None, false, false, self.rules));
        }
    }
}

/// The packet a `ray firewall test` asked about, which its reply does not repeat.
struct Probe {
    direction: firewall::Direction,
    protocol: firewall::Protocol,
    port: Option<u16>,
}

#[derive(serde::Serialize)]
struct FirewallTestOutput {
    peer: String,
    /// The identity the rules were matched against, as a short id.
    identity: String,
    direction: firewall::Direction,
    protocol: firewall::Protocol,
    port: Option<u16>,
    action: Action,
    /// `rule`, `default`, or `disabled` (the firewall is off).
    decided_by: &'static str,
    rule_index: Option<usize>,
    rule: Option<ipc::FirewallRuleView>,
    reject: bool,
    return_traffic: bool,
    networks: Vec<String>,
    connected: bool,
}

impl DisplayOut for FirewallTestOutput {
    fn print_human(&self) {
        let word = if self.reject {
            "reject".to_string()
        } else {
            self.action.to_string()
        };
        let verdict = if self.action.is_deny() {
            style::red(&word)
        } else {
            style::green(&word)
        };
        let port = self.port.map(|port| format!("/{port}")).unwrap_or_default();
        let towards = match self.direction {
            firewall::Direction::In => "from",
            firewall::Direction::Out => "to",
        };
        println!(
            "\n  {verdict}  {} {}{port} {towards} {}\n",
            self.direction,
            self.protocol,
            style::value(&self.peer)
        );
        match (self.rule_index, &self.rule) {
            (Some(index), Some(rule)) => {
                println!("{}", table(RULE_COLUMNS, vec![rule_row(index, rule)], 2));
            }
            _ if self.decided_by == "disabled" => println!(
                "  {}",
                style::red("the firewall is off, so every packet passes (ray firewall on)")
            ),
            _ => {
                println!(
                    "  no rule matched, so default {} applies: {}",
                    self.direction, self.action
                );
                if self.return_traffic {
                    println!(
                        "  {}",
                        style::faint("replies to connections this device opens still get in")
                    );
                }
            }
        }
        // What a network-scoped rule matched against, moot with the firewall off.
        if self.decided_by == "disabled" {
            println!();
            return;
        }
        let networks = if self.networks.is_empty() {
            "none".to_string()
        } else {
            self.networks.join(", ")
        };
        let source = if self.connected {
            ""
        } else {
            " (peer offline: from the rosters)"
        };
        println!(
            "\n  {}  {networks}{}\n",
            style::label("shared networks"),
            style::faint(source)
        );
    }
}

pub(crate) async fn ipc_firewall(action: FirewallAction) -> Result<()> {
    if let FirewallAction::Suggest {
        network,
        subject,
        allow,
        deny,
    } = action
    {
        return ipc_firewall_suggest(&network, &subject, allow, deny).await;
    }
    if let FirewallAction::Pending { network } = action {
        return ipc_firewall_pending(&network).await;
    }
    if let FirewallAction::Ssh { action } = action {
        return ipc_firewall_ssh(action).await;
    }
    let req = to_ipc(action)?;
    if let ipc::IpcMessage::FirewallTest {
        direction,
        protocol,
        port,
        ..
    } = &req
    {
        let probe = Probe {
            direction: *direction,
            protocol: *protocol,
            port: *port,
        };
        return ipc_firewall_test(req, probe).await;
    }
    match ipc_request(req).await? {
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        ipc::IpcMessage::ConfigValues { rows } => {
            let enabled = rows.first().is_some_and(|(_, v)| {
                crate::config::settings::parse_bool(v, false).unwrap_or(false)
            });
            printout(&FirewallAutoAcceptOutput { enabled })?;
        }
        ipc::IpcMessage::FirewallState {
            default_inbound,
            default_outbound,
            reject,
            disabled,
            mut rules,
        } => {
            if !json_enabled()
                && let Ok((self_id, networks)) = ipc_status_full().await
            {
                for rule in &mut rules {
                    rule.peer = firewall_peer_name(rule, &self_id, &networks);
                }
            }
            printout(&FirewallStateOutput {
                default_inbound,
                default_outbound,
                reject,
                disabled,
                rules: &rules,
            })?;
        }
        other => fail_reply("firewall", other),
    }
    Ok(())
}

/// `ray firewall test`: send the request [`to_ipc`] built and print the verdict.
async fn ipc_firewall_test(req: ipc::IpcMessage, probe: Probe) -> Result<()> {
    match ipc_request(req).await? {
        ipc::IpcMessage::FirewallTestResult {
            peer_name,
            identity,
            action,
            rule_index,
            mut rule,
            disabled,
            reject,
            return_traffic,
            networks,
            connected,
        } => {
            // Name the rule's peer as `ray firewall show` does.
            if !json_enabled()
                && let Some(rule) = &mut rule
                && let Ok((self_id, statuses)) = ipc_status_full().await
            {
                rule.peer = firewall_peer_name(rule, &self_id, &statuses);
            }
            let decided_by = if disabled {
                "disabled"
            } else if rule.is_some() {
                "rule"
            } else {
                "default"
            };
            printout(&FirewallTestOutput {
                peer: peer_name,
                identity,
                direction: probe.direction,
                protocol: probe.protocol,
                port: probe.port,
                action,
                decided_by,
                rule_index,
                rule,
                reject,
                return_traffic,
                networks,
                connected,
            })?;
        }
        other => fail_reply("firewall test", other),
    }
    Ok(())
}

/// Map a `ray firewall` subcommand onto the IPC request that serves it. The
/// single-value toggles carry no variant of their own: they name a settings key
/// and hand the raw `on|off` / `allow|deny` word to the daemon, which parses it
/// through the registry (`config::settings`). Kept as its own function so the
/// mapping is unit-testable without a daemon.
///
/// A bad word is still rejected here, by [`parse_on_off`]: `ray firewall` prints
/// a daemon error without failing the command, so a typo caught only
/// server-side would exit 0 instead of 1.
fn to_ipc(action: FirewallAction) -> Result<ipc::IpcMessage> {
    Ok(match action {
        FirewallAction::Add {
            direction,
            action,
            proto,
            port,
            peer,
            network,
        } => ipc::IpcMessage::FirewallAdd {
            direction: direction.parse().map_err(anyhow::Error::msg)?,
            action: action.parse().map_err(anyhow::Error::msg)?,
            protocol: proto.parse().map_err(anyhow::Error::msg)?,
            port,
            peer,
            network,
        },
        FirewallAction::Remove { index } => ipc::IpcMessage::FirewallRemove { index },
        FirewallAction::Show => ipc::IpcMessage::FirewallShow,
        FirewallAction::Test {
            peer,
            spec,
            direction,
            network,
        } => {
            let (protocol, port) = firewall::parse_probe(&spec)?;
            ipc::IpcMessage::FirewallTest {
                peer,
                direction: direction.parse().map_err(anyhow::Error::msg)?,
                protocol,
                port,
                network,
            }
        }
        FirewallAction::Default { action } => {
            // Lowercased to match the daemon's own parse (`settings::apply_firewall`):
            // otherwise `ray firewall default ALLOW` fails here while
            // `ray config set firewall.default-in ALLOW`, the same setting, works.
            let action = action.to_lowercase();
            action
                .parse::<firewall::Action>()
                .map_err(anyhow::Error::msg)?;
            crate::config_set(NodeKey::Firewall(FirewallKey::DefaultIn), action)
        }
        FirewallAction::Reject { state } => {
            parse_on_off(&state)?;
            crate::config_set(NodeKey::Firewall(FirewallKey::Reject), state)
        }
        FirewallAction::On => crate::config_set(NodeKey::Firewall(FirewallKey::Enabled), "on"),
        FirewallAction::Off => crate::config_set(NodeKey::Firewall(FirewallKey::Enabled), "off"),
        FirewallAction::Accept { network } => ipc::IpcMessage::FirewallAccept { network },
        FirewallAction::Deny { network } => ipc::IpcMessage::FirewallDeny { network },
        FirewallAction::AutoAccept {
            network,
            state: Some(state),
        } => {
            parse_on_off(&state)?;
            ipc::IpcMessage::NetConfigSet {
                network,
                key: NetworkKey::AutoAcceptFirewall,
                value: state,
            }
        }
        FirewallAction::AutoAccept {
            network,
            state: None,
        } => ipc::IpcMessage::NetConfigGet {
            network,
            key: Some(NetworkKey::AutoAcceptFirewall),
        },
        // Handled above by early return (need extra round trips / interaction).
        FirewallAction::Suggest { .. }
        | FirewallAction::Pending { .. }
        | FirewallAction::Ssh { .. } => unreachable!(),
    })
}

/// Map a `ray firewall ssh` subcommand onto its IPC request. `on|off` is the
/// `ssh` settings key: the daemon serves it through the handler that also seeds
/// the configured port's passthrough and starts/stops the listener.
fn ssh_to_ipc(action: SshAction) -> ipc::IpcMessage {
    match action {
        SshAction::On => crate::config_set(NodeKey::Global(GlobalKey::Ssh), "on"),
        SshAction::Off => crate::config_set(NodeKey::Global(GlobalKey::Ssh), "off"),
        SshAction::Allow {
            network,
            peer,
            user,
        } => ipc::IpcMessage::FirewallSshAllow {
            network,
            peer,
            users: user,
            allow: true,
        },
        SshAction::Deny { network, peer } => ipc::IpcMessage::FirewallSshAllow {
            network,
            peer,
            users: vec![],
            allow: false,
        },
        SshAction::Show { .. } => ipc::IpcMessage::FirewallSshShow,
    }
}

/// Toggle the embedded mesh SSH server or manage per-network allow lists.
pub(crate) async fn ipc_firewall_ssh(action: SshAction) -> Result<()> {
    // `show` filters the reply client-side, so keep its network before the move.
    let filter = match &action {
        SshAction::Show { network } => network.clone(),
        _ => None,
    };
    let req = ssh_to_ipc(action);
    let resp = ipc_request(req).await?;
    match resp {
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        ipc::IpcMessage::FirewallSshState {
            enabled,
            port,
            networks,
        } => render_ssh_state(enabled, port, networks, filter.as_deref())?,
        other => fail_reply("ssh", other),
    }
    Ok(())
}

/// Render `ray firewall ssh show` output (or JSON), optionally filtered to one
/// network.
fn render_ssh_state(
    enabled: bool,
    port: u16,
    networks: Vec<(String, Vec<ipc::SshAllowView>)>,
    filter: Option<&str>,
) -> Result<()> {
    let networks = networks
        .iter()
        .filter(|(network, _)| filter.is_none_or(|name| name == network))
        .map(|(network, allow)| SshNetworkOutput { network, allow })
        .collect();
    printout(&SshStateOutput {
        enabled,
        port,
        networks,
    })
}

/// Resolve within the rule's network, including every device for a user grant.
/// Keep the short identity if it is unknown or matches more than one identity.
fn firewall_peer_name(
    rule: &ipc::FirewallRuleView,
    self_id: &EndpointId,
    networks: &[ipc::NetworkStatus],
) -> String {
    let mut identities = HashSet::new();
    let mut names = BTreeSet::new();
    for network in networks {
        if rule.network != "any" && rule.network != network.name {
            continue;
        }
        if rule.peer == self_id.fmt_short().to_string() {
            identities.insert(*self_id);
            if let Some(hostname) = &network.my_hostname {
                names.insert(hostname.as_str());
            }
        }
        for peer in &network.peers {
            for identity in [Some(peer.endpoint_id), peer.user_identity]
                .into_iter()
                .flatten()
            {
                if rule.peer == identity.fmt_short().to_string() {
                    identities.insert(identity);
                    if let Some(hostname) = &peer.hostname {
                        names.insert(hostname.as_str());
                    }
                }
            }
        }
    }
    if identities.len() == 1 && !names.is_empty() {
        names.into_iter().collect::<Vec<_>>().join(", ")
    } else {
        rule.peer.clone()
    }
}

/// Render a firewall rule table as aligned columns. `default` is the catch-all
/// action shown as a header (omitted for the pending-suggestions list).
pub(crate) fn render_firewall_rules(
    default: Option<(firewall::Action, firewall::Action)>,
    reject: bool,
    disabled: bool,
    rules: &[ipc::FirewallRuleView],
) -> String {
    let mut out = String::from("\n");
    if default.is_some() {
        // The rayfish firewall is separate from (and applies on top of) the host
        // OS / kernel firewall; both must allow a packet for it to pass.
        out.push_str(&format!(
            "  {}\n\n",
            style::faint("mesh firewall (separate from your host/kernel firewall)")
        ));
    }
    if disabled && default.is_some() {
        out.push_str(&format!(
            "  {}  {}\n\n",
            style::label("status     "),
            style::red("disabled (all packets allowed; ray firewall on to re-enable)")
        ));
    }
    if let Some((inbound, outbound)) = default {
        let styled = |a: firewall::Action| {
            let s = a.to_string();
            if a.is_deny() {
                style::red(&s)
            } else {
                style::green(&s)
            }
        };
        out.push_str(&format!(
            "  {}  {}\n",
            style::label("default in "),
            styled(inbound)
        ));
        out.push_str(&format!(
            "  {}  {}\n",
            style::label("default out"),
            styled(outbound)
        ));
        let reject_styled = if reject {
            style::green("on")
        } else {
            style::faint("off")
        };
        out.push_str(&format!(
            "  {}  {}\n\n",
            style::label("reject    "),
            reject_styled
        ));
    }
    if rules.is_empty() {
        out.push_str(&format!("  {}\n", style::faint("(no rules)")));
        return out;
    }
    let rows = rules
        .iter()
        .enumerate()
        .map(|(i, r)| rule_row(i, r))
        .collect();
    out.push_str(&table(RULE_COLUMNS, rows, 4));
    out.push('\n');
    out
}

/// The header of a rule table, one column per [`rule_row`] cell.
const RULE_COLUMNS: &[&str] = &["#", "dir", "action", "proto", "port", "peer", "network", ""];

/// One rule as a table row, numbered `index`, as `ray firewall show` numbers it.
fn rule_row(index: usize, r: &ipc::FirewallRuleView) -> Vec<layout::Cell> {
    let direction = r.direction.to_string();
    let protocol = r.protocol.to_string();
    let action_s = r.action.to_string();
    let action = if r.action.is_deny() {
        style::red(&action_s)
    } else {
        style::green(&action_s)
    };
    let suggested_by = r.suggested_by.as_deref().map(style::printable);
    let sugg = suggested_by
        .as_ref()
        .map(|s| style::marker(&format!("suggested by {s}")))
        .unwrap_or_default();
    let sugg_plain = suggested_by
        .as_ref()
        .map(|s| format!("·suggested by {s}·"))
        .unwrap_or_default();
    let peer = style::printable(&r.peer);
    vec![
        layout::Cell::new(index.to_string(), style::faint(&index.to_string())),
        layout::Cell::new(direction.clone(), style::value(&direction)),
        layout::Cell::new(action_s.clone(), action),
        layout::Cell::new(protocol.clone(), style::value(&protocol)),
        layout::Cell::right(r.port.clone(), style::value(&r.port)),
        layout::Cell::new(peer.to_string(), style::value(&peer)),
        layout::Cell::new(r.network.clone(), style::faint(&r.network)),
        layout::Cell::new(sugg_plain, sugg),
    ]
}

/// `ray firewall pending`: fetch the queued suggestions, then either run the
/// interactive picker (TTY) or print a static table (piped / `--json`).
pub(crate) async fn ipc_firewall_pending(network: &str) -> Result<()> {
    let pending = ipc_request(ipc::IpcMessage::FirewallPending {
        network: network.to_string(),
    })
    .await?;
    let rules = match pending {
        ipc::IpcMessage::FirewallPendingResponse { rules, .. } => rules,
        other => fail_reply("firewall pending", other),
    };
    // Name each rule's machine as `ray firewall show` does; JSON keeps the
    // short id. The rules themselves keep it too: the daemon matches on it.
    let status = match json_enabled() {
        true => None,
        false => ipc_status_full().await.ok(),
    };
    let names: Vec<String> = rules
        .iter()
        .map(|r| match &status {
            Some((self_id, networks)) => firewall_peer_name(r, self_id, networks),
            None => r.peer.clone(),
        })
        .collect();

    // JSON and non-interactive output stop before the picker can mutate rules.
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !use_pending_picker(json_enabled(), rules.is_empty(), interactive) {
        let named: Vec<_> = rules
            .iter()
            .zip(&names)
            .map(|(r, name)| ipc::FirewallRuleView {
                peer: name.clone(),
                ..r.clone()
            })
            .collect();
        printout(&PendingFirewallOutput {
            network,
            rules: &named,
        })?;
        return Ok(());
    }

    // Interactive picker → resolve the user's per-rule decisions.
    let Some(resolution) = picker::run(network, &rules, &names)? else {
        // Ctrl-C: leave the queue untouched.
        return Ok(());
    };
    if resolution.is_empty() {
        println!("  {}", style::faint("no changes"));
        return Ok(());
    }
    match ipc_request(ipc::IpcMessage::FirewallResolveSuggestions {
        network: network.to_string(),
        accept: resolution.accept,
        deny: resolution.deny,
    })
    .await?
    {
        ipc::IpcMessage::Ok { message } => {
            println!("  {} {}", style::check(), style::value(&message));
        }
        other => fail_reply("firewall pending", other),
    }
    Ok(())
}

/// Whether `ray firewall pending` opens the picker. It reads keys from stdin
/// and draws on stdout, so it needs both to be a terminal; colour being off
/// (`NO_COLOR`) is no reason to skip it, and colour being forced on a pipe is
/// no reason to start it.
fn use_pending_picker(json: bool, no_rules: bool, interactive: bool) -> bool {
    !json && !no_rules && interactive
}

/// Parse a `--allow`/`--deny` value into `(peer, proto:ports-list)`.
///
/// The grammar is `PEER:proto:ports`, but the leading `PEER:` is optional: when
/// the value begins with a protocol keyword (`tcp`/`udp`/`icmp`/`any`) the peer
/// defaults to `*` (any peer). So `tcp:22` is read as "tcp/22 from any peer"
/// (the intuitive form) instead of "any port from a peer named `tcp`", which
/// would silently drop on the joiner (unresolvable hostname) and materialize no
/// rule at all, inverting the intent.
pub(crate) fn parse_suggest_token(spec: &str, flag: &str) -> Result<(String, String)> {
    let spec = spec.trim();
    anyhow::ensure!(
        !spec.is_empty(),
        "{flag} expects PEER:proto:ports (e.g. '*:tcp:22'), got an empty value"
    );
    // A leading protocol keyword means the peer was omitted: treat the whole
    // value as the proto:ports list against any peer.
    let first = spec.split(':').next().unwrap_or("");
    if first.parse::<firewall::Protocol>().is_ok() {
        return Ok(("*".to_string(), spec.to_string()));
    }
    let (peer, ports) = spec
        .split_once(':')
        .with_context(|| format!("{flag} expects PEER:proto:ports, got '{spec}'"))?;
    anyhow::ensure!(
        !peer.is_empty() && !ports.is_empty(),
        "{flag} expects PEER:proto:ports, got '{spec}'"
    );
    Ok((peer.to_string(), ports.to_string()))
}

/// `ray firewall suggest`: read the network's current suggestions, merge the
/// requested subject edits, and publish the updated set (coordinator-only).
pub(crate) async fn ipc_firewall_suggest(
    network: &str,
    subject: &str,
    allow: Vec<String>,
    deny: Vec<String>,
) -> Result<()> {
    use ray_proto::HostSuggestions;

    let mut suggestions = match ipc_request(ipc::IpcMessage::FirewallSuggestions {
        network: network.to_string(),
    })
    .await?
    {
        ipc::IpcMessage::FirewallSuggestionsResponse { suggestions } => suggestions,
        other => fail_reply("error", other),
    };

    let entry = suggestions.entry(subject.to_string()).or_default();
    for a in &allow {
        let (peer, ports) = parse_suggest_token(a, "--allow")?;
        firewall::parse_excluded_peers(&peer)?;
        entry.allows.insert(peer, ports);
    }
    for d in &deny {
        let (peer, ports) = parse_suggest_token(d, "--deny")?;
        anyhow::ensure!(
            firewall::parse_excluded_peers(&peer)?.is_none(),
            "excluded-peer selector '{peer}' is only valid in allows"
        );
        entry.denies.insert(peer, ports);
    }
    // Drop a now-empty subject so removing all of a host's rules clears it.
    if entry == &HostSuggestions::default() {
        suggestions.remove(subject);
    }

    ipc_mutate(ipc::IpcMessage::FirewallSuggest {
        network: network.to_string(),
        suggestions,
    })
    .await
}

#[derive(Debug, serde::Serialize)]
struct HostIdentityMatch<'a> {
    network: &'a str,
    hostname: &'a str,
    identity: EndpointId,
    paired: bool,
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct IdentityMatchesOutput<'a, 'b> {
    json: serde_json::Value,
    #[serde(skip)]
    matches: &'a [HostIdentityMatch<'b>],
}

impl DisplayOut for IdentityMatchesOutput<'_, '_> {
    fn print_human(&self) {
        println!("{}", identity_matches_text(self.matches));
    }
}

/// Search joined hostnames, optionally restricted to one network.
fn host_identity_matches<'a>(
    networks: &'a [ipc::NetworkStatus],
    self_id: &EndpointId,
    hostname: &'a str,
    network: Option<&str>,
) -> Result<Vec<HostIdentityMatch<'a>>> {
    if let Some(network) = network
        && !networks.iter().any(|net| net.name == network)
    {
        anyhow::bail!("network '{network}' not found (is it active?)");
    }
    let mut matches: Vec<_> = networks
        .iter()
        .filter(|net| network.is_none_or(|name| net.name == name))
        .filter_map(|net| {
            let (identity, paired) = resolve_host_identity(net, self_id, hostname)?;
            Some(HostIdentityMatch {
                network: &net.name,
                hostname,
                identity,
                paired,
            })
        })
        .collect();
    if matches.is_empty() {
        if let Some(network) = network {
            anyhow::bail!("host '{hostname}' is not currently joined on '{network}'");
        }
        anyhow::bail!("host '{hostname}' is not currently joined on any network");
    }
    matches.sort_by(|a, b| a.network.cmp(b.network));
    Ok(matches)
}

fn identity_matches_text(matches: &[HostIdentityMatch<'_>]) -> String {
    let Some(first) = matches.first() else {
        return String::new();
    };
    if matches.iter().all(|m| m.identity == first.identity) {
        return first.identity.to_string();
    }
    let rows = matches
        .iter()
        .map(|m| {
            let identity = m.identity.to_string();
            vec![
                layout::Cell::new(m.network, style::value(m.network)),
                layout::Cell::new(m.hostname, style::value(m.hostname)),
                layout::Cell::new(identity.clone(), style::rose(&identity)),
            ]
        })
        .collect();
    table(&["network", "name", "identity"], rows, 2)
}

/// JSON retains each matching network, even when identities are equal.
fn identity_matches_json(matches: &[HostIdentityMatch<'_>]) -> serde_json::Value {
    if let [single] = matches {
        serde_json::json!(single)
    } else {
        serde_json::json!(matches)
    }
}

pub(crate) async fn cmd_identityof(peer: &str, hostname: Option<&str>) -> Result<()> {
    let (self_id, networks) = ipc_status_full().await?;
    let network = hostname.map(|_| peer);
    let matches = host_identity_matches(&networks, &self_id, hostname.unwrap_or(peer), network)?;
    printout(&IdentityMatchesOutput {
        json: identity_matches_json(&matches),
        matches: &matches,
    })
}

/// Resolve a joined hostname or local alias to `(identity, paired)` on one
/// network: self matches by device identity; a peer prefers its user identity
/// when paired, else its device endpoint id; local aliases resolve directly to
/// their stored identity. Shared by `ray identityof` and `ray alias set`.
pub(crate) fn resolve_host_identity(
    net: &ipc::NetworkStatus,
    self_id: &EndpointId,
    hostname: &str,
) -> Option<(EndpointId, bool)> {
    if net.my_hostname.as_deref() == Some(hostname) {
        Some((*self_id, false))
    } else if let Some(peer) = net
        .peers
        .iter()
        .find(|p| p.hostname.as_deref() == Some(hostname))
    {
        Some(match peer.user_identity {
            Some(u) => (u, true),
            None => (peer.endpoint_id, false),
        })
    } else if let Some(aliased) = net.aliases.get(hostname)
        && let Ok(id) = aliased.parse::<EndpointId>()
    {
        let paired = net.peers.iter().any(|p| p.user_identity == Some(id));
        Some((id, paired))
    } else {
        None
    }
}

/// Fetch live status: this node's own device identity
/// plus every network's roster. The identity is needed to resolve an alias that
/// names the coordinator itself.
pub(crate) async fn ipc_status_full() -> Result<(EndpointId, Vec<ipc::NetworkStatus>)> {
    match ipc_request(ipc::IpcMessage::Status).await? {
        ipc::IpcMessage::StatusResponse(NodeStatus {
            endpoint_id,
            networks,
            ..
        }) => Ok((endpoint_id, networks)),
        other => anyhow::bail!("unexpected status response: {other:?}"),
    }
}

/// Parse and canonicalize each alias's identity value (`name -> identity`),
/// erroring on a value that isn't a valid identity so a typo fails fast instead
/// of silently resolving to nothing.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_picker_needs_a_terminal_not_colour() {
        assert!(use_pending_picker(false, false, true));
        assert!(!use_pending_picker(false, false, false));
        assert!(!use_pending_picker(true, false, true));
        assert!(!use_pending_picker(false, true, true));
    }

    /// `IpcMessage` has no `PartialEq` (it carries wire types that don't want
    /// one), so compare the settings-key mapping as a tuple.
    fn config_set_of(action: FirewallAction) -> (NodeKey, String) {
        match to_ipc(action).unwrap() {
            ipc::IpcMessage::ConfigSet {
                key,
                value,
                replace,
            } => {
                assert!(!replace, "a toggle never replaces a list");
                (key, value)
            }
            other => panic!("expected ConfigSet, got {other:?}"),
        }
    }

    /// The single-value toggles must land on settings keys, not on bespoke IPC
    /// variants, and must pass the user's word through unparsed so the daemon's
    /// registry is the only place that decides what `on` means.
    #[test]
    fn firewall_subcommands_map_onto_the_settings_keys() {
        assert_eq!(
            config_set_of(FirewallAction::Off),
            (NodeKey::Firewall(FirewallKey::Enabled), "off".to_string())
        );
        assert_eq!(
            config_set_of(FirewallAction::On),
            (NodeKey::Firewall(FirewallKey::Enabled), "on".to_string())
        );
        assert_eq!(
            config_set_of(FirewallAction::Default {
                action: "deny".into()
            }),
            (
                NodeKey::Firewall(FirewallKey::DefaultIn),
                "deny".to_string()
            )
        );
        assert_eq!(
            config_set_of(FirewallAction::Reject { state: "on".into() }),
            (NodeKey::Firewall(FirewallKey::Reject), "on".to_string())
        );

        // Auto-accept is per-network, so it takes the network-scoped variant.
        match to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: Some("off".into()),
        })
        .unwrap()
        {
            ipc::IpcMessage::NetConfigSet {
                network,
                key,
                value,
            } => {
                assert_eq!(network, "gaming");
                assert_eq!(key, NetworkKey::AutoAcceptFirewall);
                assert_eq!(value, "off");
            }
            other => panic!("expected NetConfigSet, got {other:?}"),
        }
        match to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: None,
        })
        .unwrap()
        {
            ipc::IpcMessage::NetConfigGet { network, key } => {
                assert_eq!(network, "gaming");
                assert_eq!(key, Some(NetworkKey::AutoAcceptFirewall));
            }
            other => panic!("expected NetConfigGet, got {other:?}"),
        }
    }

    /// A bad toggle word must still fail the command (exit 1, not a printed
    /// daemon error and exit 0) and must fail with the wording these commands
    /// have always used, which is not the settings registry's wording.
    #[test]
    fn a_bad_toggle_word_fails_with_the_original_message() {
        let err = to_ipc(FirewallAction::Reject {
            state: "maybe".into(),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "expected `on` or `off`, got 'maybe'");

        let err = to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: Some("maybe".into()),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "expected `on` or `off`, got 'maybe'");

        // `firewall default` parses an allow/deny word, with its own message.
        let err = to_ipc(FirewallAction::Default {
            action: "maybe".into(),
        })
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid action 'maybe' (expected 'allow' or 'deny')"
        );
    }

    /// `firewall test` parses its packet and direction here, so a malformed one
    /// fails the command before the daemon is asked.
    #[test]
    fn firewall_test_maps_onto_its_request() {
        let test = |spec: &str, direction: &str| {
            to_ipc(FirewallAction::Test {
                peer: "laptop".into(),
                spec: spec.into(),
                direction: direction.into(),
                network: Some("home".into()),
            })
        };
        match test("udp:53", "out").unwrap() {
            ipc::IpcMessage::FirewallTest {
                peer,
                direction,
                protocol,
                port,
                network,
            } => {
                assert_eq!(peer, "laptop");
                assert_eq!(direction, firewall::Direction::Out);
                assert_eq!(protocol, firewall::Protocol::Udp);
                assert_eq!(port, Some(53));
                assert_eq!(network.as_deref(), Some("home"));
            }
            other => panic!("expected FirewallTest, got {other:?}"),
        }
        assert!(test("tcp:80-443", "in").is_err());
        assert!(test("any", "in").is_err());
        assert!(test("tcp:22", "sideways").is_err());
    }

    /// `ray firewall ssh on|off` must go through the `ssh` key, which is the
    /// only path that also seeds the configured port's passthrough and starts the listener.
    #[test]
    fn ssh_toggle_maps_onto_the_ssh_key() {
        for (action, want) in [(SshAction::On, "on"), (SshAction::Off, "off")] {
            match ssh_to_ipc(action) {
                ipc::IpcMessage::ConfigSet { key, value, .. } => {
                    assert_eq!(key, NodeKey::Global(GlobalKey::Ssh));
                    assert_eq!(value, want);
                }
                other => panic!("expected ConfigSet, got {other:?}"),
            }
        }
    }

    fn peer(hostname: &str, user: Option<iroh::EndpointId>) -> ipc::PeerStatus {
        ipc::PeerStatus {
            endpoint_id: iroh::SecretKey::generate().public(),
            ipv6: "200::2".parse().unwrap(),
            hostname: Some(hostname.to_string()),
            user_identity: user,
            is_own_device: false,
            incompatible: false,
            connection: None,
            rtt_high: false,
            state: ipc::PeerState::Idle,
            exit_node: false,
            exit_in_use: false,
            is_coordinator: false,
        }
    }

    fn net(my_hostname: Option<&str>, peers: Vec<ipc::PeerStatus>) -> ipc::NetworkStatus {
        ipc::NetworkStatus {
            name: "n".to_string(),
            role: ipc::NetworkRole::Member,
            mode: None,
            my_ipv6: "200::1".parse().unwrap(),
            my_hostname: my_hostname.map(|s| s.to_string()),
            network_key: None,
            member_count: 0,
            peers,
            pending_suggestions: 0,
            pending_requests: 0,
            aliases: Default::default(),
            ephemeral_ttl_secs: None,
            my_exit_node: None,
            exit_offering: false,
            incompatible: None,
            group: None,
            created_at: None,
        }
    }

    #[test]
    fn firewall_peer_names_respect_network_scope_and_shared_users() {
        let self_id = iroh::SecretKey::generate().public();
        let user_id = iroh::SecretKey::generate().public();
        let first = peer("build-box", Some(user_id));
        let mut other = first.clone();
        other.hostname = Some("other-name".into());
        let mut other_network = net(None, vec![other]);
        other_network.name = "other-network".into();
        let networks = [
            net(
                Some("coordinator"),
                vec![first.clone(), peer("gpu-box", Some(user_id))],
            ),
            other_network,
        ];
        let mut rule = ipc::FirewallRuleView {
            direction: firewall::Direction::In,
            action: firewall::Action::Allow,
            protocol: firewall::Protocol::Any,
            port: "*".into(),
            peer: first.endpoint_id.fmt_short().to_string(),
            network: "n".into(),
            suggested_by: None,
        };
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "build-box");
        rule.network = "other-network".into();
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "other-name");
        rule.network = "missing-network".into();
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), rule.peer);
        rule.network = "n".into();
        rule.peer = user_id.fmt_short().to_string();
        assert_eq!(
            firewall_peer_name(&rule, &self_id, &networks),
            "build-box, gpu-box"
        );
        rule.peer = self_id.fmt_short().to_string();
        assert_eq!(
            firewall_peer_name(&rule, &self_id, &networks),
            "coordinator"
        );
        for peer in ["any", "any except build-box", "unknown-id"] {
            rule.peer = peer.into();
            assert_eq!(firewall_peer_name(&rule, &self_id, &networks), peer);
        }
    }

    #[test]
    fn resolve_self_hostname_returns_self_id() {
        let n = net(Some("me"), vec![]);
        let self_id = iroh::SecretKey::generate().public();
        let got = resolve_host_identity(&n, &self_id, "me");
        assert_eq!(got, Some((self_id, false)));
    }

    #[test]
    fn resolve_paired_peer_prefers_user_identity() {
        let user = iroh::SecretKey::generate().public();
        let n = net(Some("me"), vec![peer("alice", Some(user))]);
        let got = resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "alice");
        assert_eq!(got, Some((user, true)));
    }

    #[test]
    fn resolve_unpaired_peer_uses_endpoint_id() {
        let p = peer("bob", None);
        let want = p.endpoint_id;
        let n = net(Some("me"), vec![p]);
        let got = resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "bob");
        assert_eq!(got, Some((want, false)));
    }

    #[test]
    fn resolve_unknown_hostname_is_none() {
        let n = net(Some("me"), vec![peer("alice", None)]);
        assert_eq!(
            resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "ghost"),
            None
        );
    }

    #[test]
    fn identityof_lists_conflicting_names_with_full_identities() {
        let self_id = iroh::SecretKey::generate().public();
        let remote = peer("build-box", None);
        let remote_id = remote.endpoint_id;
        let mut first = net(None, vec![remote]);
        first.name = "network-b".into();
        let mut second = net(Some("build-box"), vec![]);
        second.name = "network-a".into();
        let networks = [first, second];
        let matches = host_identity_matches(&networks, &self_id, "build-box", None).unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].network, "network-a");
        assert_eq!(matches[0].identity, self_id);
        assert_eq!(matches[1].identity, remote_id);
        let output = identity_matches_text(&matches);
        for value in [
            "network",
            "name",
            "identity",
            "network-a",
            "network-b",
            "build-box",
        ] {
            assert!(output.contains(value), "missing {value}: {output}");
        }
        assert!(output.contains(&self_id.to_string()));
        assert!(output.contains(&remote_id.to_string()));
        let json = identity_matches_json(&matches);
        assert_eq!(json.as_array().unwrap().len(), 2);
        assert_eq!(json[0]["network"], "network-a");
        assert_eq!(json[1]["identity"], remote_id.to_string());

        let scoped =
            host_identity_matches(&networks, &self_id, "build-box", Some("network-b")).unwrap();
        assert_eq!(identity_matches_text(&scoped), remote_id.to_string());
        let json = identity_matches_json(&scoped);
        assert_eq!(json["network"], "network-b");
        assert_eq!(json["hostname"], "build-box");
        assert_eq!(json["identity"], remote_id.to_string());
        assert_eq!(json["paired"], false);
    }

    #[test]
    fn identityof_prints_shared_user_identity_once_across_networks() {
        let user = iroh::SecretKey::generate().public();
        let mut first = net(None, vec![peer("build-box", Some(user))]);
        first.name = "network-a".into();
        let mut second = net(None, vec![peer("build-box", Some(user))]);
        second.name = "network-b".into();
        let networks = [first, second];
        let matches = host_identity_matches(&networks, &user, "build-box", None).unwrap();
        assert_eq!(identity_matches_text(&matches), user.to_string());
        let json = identity_matches_json(&matches);
        assert_eq!(json.as_array().unwrap().len(), 2);
        assert_eq!(json[0]["paired"], true);
        assert_eq!(json[1]["identity"], user.to_string());
    }

    #[test]
    fn identityof_reports_missing_hosts_and_networks() {
        let self_id = iroh::SecretKey::generate().public();
        let networks = [net(None, vec![peer("build-box", None)])];
        for networks in [&networks[..], &[]] {
            let error =
                host_identity_matches(networks, &self_id, "missing-host", None).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("not currently joined on any network")
            );
        }
        let error =
            host_identity_matches(&networks, &self_id, "build-box", Some("missing-network"))
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("network 'missing-network' not found")
        );
        let error =
            host_identity_matches(&networks, &self_id, "missing-host", Some("n")).unwrap_err();
        assert!(error.to_string().contains("not currently joined on 'n'"));
    }

    #[test]
    fn identityof_resolves_local_aliases() {
        let self_id = iroh::SecretKey::generate().public();
        let user_id = iroh::SecretKey::generate().public();
        let remote = peer("laptop", Some(user_id));
        let mut n = net(Some("coord"), vec![remote]);
        n.aliases.insert("alice".into(), user_id.to_string());
        let offline_id = iroh::SecretKey::generate().public();
        n.aliases.insert("offline".into(), offline_id.to_string());
        // A real joined hostname takes precedence over an alias of the same name.
        n.aliases.insert("laptop".into(), offline_id.to_string());

        let networks = [n];
        let matched = host_identity_matches(&networks, &self_id, "alice", None).unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].identity, user_id);
        assert!(matched[0].paired);

        let scoped = host_identity_matches(&networks, &self_id, "offline", Some("n")).unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].identity, offline_id);
        assert!(!scoped[0].paired);

        let host_wins = host_identity_matches(&networks, &self_id, "laptop", Some("n")).unwrap();
        assert_eq!(host_wins[0].identity, user_id);
    }
}
