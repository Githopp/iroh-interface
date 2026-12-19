//! The declarative mesh file that a NixOS module generates, and that the
//! daemon reads at startup.
//!
//! It is the whole configuration of a static mesh: the node identity, the mesh
//! name, how the mesh is carried, the peer list with each peer's SSH ed25519
//! public key, and node settings by their `irohif config` key names. The daemon
//! only ever reads it;
//! every write goes to the ordinary config tree. Unknown fields are errors on
//! purpose: a typo in Nix must fail the daemon loudly at startup instead of
//! being silently ignored and quietly halving the mesh.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use iroh::EndpointId;
use irohif_proto::settings::{FirewallKey, GlobalKey, NetworkKey};
use serde::Deserialize;

use super::{NetworkConfig, StaticPeer, TransportMode};
use crate::{config, firewall, hostname, ssh_key};

/// The file as it is written on disk.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeConfig {
    /// OpenSSH ed25519 private key used as the node identity.
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    pub mesh: MeshSection,
    /// Node settings by `irohif config` key name (e.g. "mdns" = "off",
    /// "firewall.enabled" = "off").
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    /// Which peer this node's internet traffic leaves through (`[exit]`).
    #[serde(default)]
    pub exit: Option<ExitSection>,
}

/// The mesh this node belongs to.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSection {
    pub name: String,
    /// How the mesh is carried: absent (or `"default"`) is iroh's direct paths
    /// and relays, `"tor"` also carries it over Tor onion services.
    ///
    /// It is a property of the mesh, so every node of a static mesh has to say
    /// the same thing: the value is what turns the Tor transport on when this
    /// node builds its endpoint, and a peer that cannot reach an onion service
    /// only meets this node over the default transport.
    #[serde(default, deserialize_with = "transport_mode")]
    pub transport: Option<TransportMode>,
    #[serde(default)]
    pub peers: Vec<PeerSection>,
}

/// One peer, named by the SSH public key its node is configured with.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSection {
    pub name: String,
    /// `ssh-ed25519 AAAA... [comment]`
    pub key: String,
    /// This peer offers internet access to the rest of the mesh: any peer may
    /// name it in `[exit] use` and route its traffic through it.
    ///
    /// The file is the trust boundary for a static mesh — there is no
    /// coordinator to record an offer and no signed roster to carry one — so
    /// this flag alone decides who exits. Setting it also asserts that the
    /// gateway has **both** an IPv4 and an IPv6 uplink: the roster entry it
    /// produces claims [`crate::membership::ExitFamilies::Dual`], since nothing
    /// on a static mesh ever probes the gateway's uplinks.
    #[serde(default)]
    pub exit_node: bool,
    /// This exit node also offers Tor egress: it runs a Tor client with a
    /// TransPort and a DNSPort, and a client that says `[exit] tor = true`
    /// leaves the mesh through Tor there instead of through this node's own
    /// uplink. Only meaningful with `exit_node = true` on the same entry, which
    /// validation enforces.
    #[serde(default)]
    pub exit_tor: bool,
}

/// Where this node's internet traffic leaves the mesh (`[exit]`).
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitSection {
    /// The peer to route every non-mesh packet through. It must be named in the
    /// peer list with `exit_node = true`, and cannot be this node.
    ///
    /// The choice is written into the network config on every daemon start, so
    /// a runtime `irohif exit-node use` lasts only until the next start: the file
    /// then wins again.
    #[serde(rename = "use", default)]
    pub use_peer: Option<String>,
    /// Send this node's exit traffic through the gateway's Tor client instead
    /// of out of the gateway's own uplink. Needs `use`, and the peer named
    /// there must say `exit_tor = true`.
    #[serde(default)]
    pub tor: bool,
}

/// A static mesh that passed validation: what the daemon can actually use.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedMesh {
    pub name: String,
    pub peers: Vec<StaticPeer>,
    pub my_name: String,
    pub network_id: EndpointId,
    /// How the mesh is carried, from `[mesh] transport`. `None` = the default
    /// transport, whether the file left the key out or spelled out
    /// `"default"`.
    pub transport: Option<TransportMode>,
    /// The exit peer this node routes its internet traffic through, from
    /// `[exit] use`. `None` = direct egress.
    pub exit_use: Option<EndpointId>,
}

/// Parse the file's contents. I/O is [`load`]'s job.
pub fn parse(text: &str) -> Result<DeclarativeConfig> {
    toml::from_str(text).context("parsing the declarative mesh file")
}

/// Read and parse the file at `path`.
pub fn load(path: &Path) -> Result<DeclarativeConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the declarative mesh file {}", path.display()))?;
    parse(&text).with_context(|| format!("in the declarative mesh file {}", path.display()))
}

/// The `[mesh] transport` spellings this file accepts, for an error message.
const TRANSPORT_NAMES: &str = "\"default\", \"tor\"";

/// Parse the lowercase `transport` value the mesh file carries.
///
/// [`TransportMode`]'s own serde form is the one the IPC messages use
/// (`"Default"`/`"Tor"`), and those messages are stored and versioned by their
/// names, so the mesh file maps its own spelling instead of borrowing that one.
fn transport_mode<'de, D>(deserializer: D) -> Result<Option<TransportMode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.as_str() {
        "default" => Ok(Some(TransportMode::Default)),
        "tor" => Ok(Some(TransportMode::Tor)),
        other => Err(serde::de::Error::custom(format!(
            "unknown transport {other:?} (accepted values: {TRANSPORT_NAMES})"
        ))),
    }
}

/// Check every field and turn the file into the roster the daemon runs on.
///
/// `my_id` is this node's identity (from `identity_file`); it must appear in
/// the peer list, since a static mesh has no coordinator to admit anyone and
/// the peer entry is what gives this node its name.
pub fn validate(cfg: &DeclarativeConfig, my_id: EndpointId) -> Result<ValidatedMesh> {
    let name = cfg.mesh.name.as_str();
    // The mesh name becomes a DNS label, so it is a hostname, not one of the
    // generated three-word names: people name their mesh `home`.
    anyhow::ensure!(
        hostname::is_valid_hostname(name),
        "invalid mesh name {name:?}: use 1-63 lowercase ASCII letters, digits, or hyphens"
    );

    // Turning the mesh over to Tor is a build capability, not something to
    // degrade quietly: a node that runs without it cannot be reached over an
    // onion service, so refuse at startup the way `irohif join --tor` does.
    // `None` and `Some(Default)` are the same transport, so normalize them.
    let transport = cfg.mesh.transport.clone().filter(|mode| !mode.is_default());
    anyhow::ensure!(
        !transport.as_ref().is_some_and(|mode| mode.is_tor()) || cfg!(feature = "tor"),
        "mesh {name}: transport = \"tor\" needs a build with Tor support and this build has \
         none; use a build with the `tor` feature (the Nix package `irohif-tor`, which \
         services.irohif.tor.transport.enable selects)"
    );

    let mut peers = Vec::with_capacity(cfg.mesh.peers.len());
    let mut seen_names = HashSet::new();
    let mut seen_keys: HashMap<EndpointId, &str> = HashMap::new();
    for peer in &cfg.mesh.peers {
        anyhow::ensure!(
            hostname::is_valid_hostname(&peer.name),
            "peer {:?} in mesh {name}: not a valid hostname",
            peer.name
        );
        let identity = ssh_key::parse_public_key(&peer.key).with_context(|| {
            format!(
                "peer {:?} in mesh {name}: invalid SSH public key",
                peer.name
            )
        })?;
        anyhow::ensure!(
            seen_names.insert(peer.name.as_str()),
            "peer name {:?} appears more than once in mesh {name}",
            peer.name
        );
        if let Some(other) = seen_keys.insert(identity, peer.name.as_str()) {
            anyhow::bail!(
                "peers {other:?} and {:?} in mesh {name} have the same key",
                peer.name
            );
        }
        // Tor egress is an exit node's capability, not a mode: a node that
        // forwards nothing cannot also forward it through Tor, and accepting
        // the flag alone would leave a client's `[exit] tor` pointing at a
        // gateway that has nothing to route through.
        anyhow::ensure!(
            !peer.exit_tor || peer.exit_node,
            "peer {:?} in mesh {name}: exit_tor = true needs exit_node = true on the same entry",
            peer.name
        );
        peers.push(StaticPeer {
            name: peer.name.clone(),
            identity,
            exit_node: peer.exit_node,
            exit_tor: peer.exit_tor,
        });
    }

    let my_name = peers
        .iter()
        .find(|peer| peer.identity == my_id)
        .map(|peer| peer.name.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "this node's key ({}) is not in the peer list of mesh {name}",
                ssh_key::openssh_public_key(&my_id)
            )
        })?;

    // `[exit] tor` is a property of a selection, so there has to be one before
    // it can mean anything: the file says where traffic leaves, and Tor is how
    // it leaves *there*.
    let wants_tor = cfg.exit.as_ref().is_some_and(|exit| exit.tor);
    anyhow::ensure!(
        !wants_tor
            || cfg
                .exit
                .as_ref()
                .is_some_and(|exit| exit.use_peer.is_some()),
        "exit tor = true in mesh {name} needs `use`: Tor egress goes through an exit node, so \
         name the one to route through"
    );

    // `[exit] use` names a gateway by its peer-list name. All four refusals are
    // about what the file itself says, so none of them can heal at runtime: a
    // name that is not a peer will never be one, a peer without
    // `exit_node = true` never offers anything to route through, and a peer
    // without `exit_tor = true` runs no Tor client to hand traffic to.
    let exit_use = match cfg.exit.as_ref().and_then(|exit| exit.use_peer.as_deref()) {
        None => None,
        Some(want) => {
            let Some(peer) = peers.iter().find(|peer| peer.name == want) else {
                anyhow::bail!(
                    "exit use = {want:?} in mesh {name} names no peer; the peer list has: {}",
                    peer_names(&peers)
                );
            };
            anyhow::ensure!(
                peer.exit_node,
                "exit use = {want:?} in mesh {name}: that peer does not offer an exit node; \
                 set exit_node = true on its [[mesh.peers]] entry to let this node route \
                 through it"
            );
            anyhow::ensure!(
                want != my_name,
                "exit use = {want:?} in mesh {name} names this node; a node cannot route its \
                 internet traffic through itself"
            );
            anyhow::ensure!(
                !wants_tor || peer.exit_tor,
                "exit tor = true in mesh {name}: peer {want:?} does not offer Tor egress; set \
                 exit_tor = true on its [[mesh.peers]] entry to route through its Tor client"
            );
            Some(peer.identity)
        }
    };

    for key in cfg.settings.keys() {
        if GlobalKey::parse(key).is_some() || FirewallKey::parse(key).is_some() {
            continue;
        }
        if NetworkKey::parse(key).is_some() {
            anyhow::bail!(
                "setting {key:?} in the declarative mesh file is per-network \
                 and needs a network name; only node settings belong here"
            );
        }
        anyhow::bail!(
            "unknown setting {key:?} in the declarative mesh file (valid names: {})",
            valid_setting_names()
        );
    }

    Ok(ValidatedMesh {
        name: cfg.mesh.name.clone(),
        peers,
        my_name,
        network_id: static_network_id(name),
        transport,
        exit_use,
    })
}

/// The peer names of a validated list, comma-joined, for an error message.
fn peer_names(peers: &[StaticPeer]) -> String {
    if peers.is_empty() {
        return "none".to_string();
    }
    peers
        .iter()
        .map(|peer| peer.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Write the file's state into the daemon's own config store, so the rest of
/// the daemon reads it as usual instead of knowing about the file.
///
/// Fully declarative: what the file does not say is reset. A global or firewall
/// setting the file omits is applied with an empty value, which is exactly what
/// `irohif config unset` does, and networks the file does not name are deleted.
/// Firewall *rules* are not settings and are left alone.
///
/// Exit nodes are part of the same rule. A node whose own peer entry says
/// `exit_node = true` offers itself to every peer in the file
/// (`exit_allow = ["*"]`): the file is the trust boundary, so the allow-list
/// does not need to enumerate anyone. `[exit] use` becomes `exit_node_use`, and
/// `[exit] tor` its `exit_node_tor`. Tor egress is the same rule on the other
/// side: an entry with `exit_tor = true` sets this node's `exit_tor_offer`, the
/// flag its daemon checks a client's request against. All of them are rewritten
/// here on every daemon start, which is what makes a runtime
/// `irohif exit-node use` last only until the next start — the file wins again
/// then.
///
/// `[mesh] transport` follows the same rule: it is the saved network's
/// `transport`, the field `bootstrap` reads to decide whether the endpoint
/// carries the mesh over Tor, and the whole network is rebuilt from the file on
/// every start. Dropping the key therefore turns Tor off again.
pub fn apply(cfg: &DeclarativeConfig, mesh: &ValidatedMesh) -> Result<()> {
    // The value the file gives the setting, or "" to reset it. The settings
    // registry reads "" as "go back to the default" for every key.
    let value = |key: &str| cfg.settings.get(key).map(String::as_str).unwrap_or("");

    config::update_settings(|app| {
        for key in GlobalKey::ALL.iter().copied() {
            config::config_set(app, key, value(key.name()), true)?;
        }
        // A static mesh has no coordinator to approve a pending join, and a
        // queued join to some other network contradicts the file.
        app.pending_joins.clear();
        Ok(())
    })?;

    let mut fw = firewall::load_firewall()?;
    for key in FirewallKey::ALL.iter().copied() {
        config::settings::apply_firewall(&mut fw, key, value(key.name()))?;
    }
    firewall::save_firewall(&fw)?;

    let stored = config::load()?;
    for net in stored.networks.iter().filter(|net| net.name != mesh.name) {
        if config::delete_network(&net.name)? {
            tracing::info!(network = %net.name, "removed network not in the declarative config");
        }
    }

    // Replace whatever was saved under the mesh name: the file, not the store,
    // is the source of truth for this network. `["*"]` rather than the peer
    // identities: every peer in the file may use this node as its exit.
    let mine = mesh.peers.iter().find(|peer| peer.name == mesh.my_name);
    let i_offer_exit = mine.is_some_and(|peer| peer.exit_node);
    let i_offer_tor = mine.is_some_and(|peer| peer.exit_tor);
    config::save_network(&NetworkConfig {
        name: mesh.name.clone(),
        my_hostname: Some(mesh.my_name.clone()),
        network_public_key: Some(mesh.network_id),
        static_peers: mesh.peers.clone(),
        // What `bootstrap` reads when it decides whether to build the endpoint
        // with the Tor transport, so this is the field that carries
        // `[mesh] transport` into the running daemon.
        transport: mesh.transport.clone(),
        exit_allow: if i_offer_exit {
            vec!["*".to_string()]
        } else {
            Vec::new()
        },
        // The same string form `irohif exit-node use` stores, so the data plane
        // resolves it through the roster identically.
        exit_node_use: mesh.exit_use.map(|id| id.to_string()),
        exit_node_tor: mesh.exit_use.is_some() && cfg.exit.as_ref().is_some_and(|exit| exit.tor),
        exit_tor_offer: i_offer_tor,
        ..NetworkConfig::default()
    })?;
    Ok(())
}

/// The node settings the declarative file may carry, comma-joined.
///
/// [`irohif_proto::settings::key_list`] deliberately omits nothing, but its
/// per-network names are exactly what this file must refuse, so it is not the
/// list to quote in the error.
fn valid_setting_names() -> String {
    GlobalKey::ALL
        .iter()
        .map(|key| key.name())
        .chain(FirewallKey::ALL.iter().map(|key| key.name()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The mesh's network id: the same on every node, derived from the mesh name
/// alone.
///
/// It is a valid Ed25519 public key for which nobody holds the secret key, so
/// it names the network without anyone being able to sign for it. Hashing into
/// `SecretKey::from_bytes(..).public()` would be wrong twice over: it hands the
/// daemon a key it *could* sign with, and it makes every node a potential
/// forger for the whole mesh. The counter only exists because a random 32-byte
/// string is not always a canonical point, and skipping to the next candidate
/// keeps the result deterministic.
pub fn static_network_id(mesh_name: &str) -> EndpointId {
    for counter in 0u32.. {
        let bytes = blake3::derive_key(
            "irohif static mesh network id v1",
            &[mesh_name.as_bytes(), b"\0", &counter.to_be_bytes()].concat(),
        );
        if let Ok(id) = EndpointId::from_bytes(&bytes) {
            return id;
        }
    }
    unreachable!("a 32-byte string is a valid Ed25519 public key within a few tries")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors. The keys are real; the mesh addresses that would be derived
    // from them are irrelevant here.
    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C vec1";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsv+J9Sz0JY7rPvOSJsepnSW8eT147To1llBu95lha4 vec2";

    fn id_a() -> EndpointId {
        ssh_key::parse_public_key(KEY_A).expect("test vector A is a valid key")
    }

    fn id_b() -> EndpointId {
        ssh_key::parse_public_key(KEY_B).expect("test vector B is a valid key")
    }

    /// The full file a NixOS module would generate.
    fn example() -> String {
        format!(
            r#"
identity_file = "/etc/irohif/node-key"

[mesh]
name = "home"

[[mesh.peers]]
name = "vec1"
key = "{KEY_A}"

[[mesh.peers]]
name = "vec2"
key = "{KEY_B}"

[settings]
mdns = "off"
"firewall.enabled" = "off"
"#
        )
    }

    /// Validate `text` and return the whole error chain, contexts included.
    fn validate_error(text: &str, my_id: EndpointId) -> String {
        let cfg = parse(text).expect("the TOML itself is valid");
        format!(
            "{:#}",
            validate(&cfg, my_id).expect_err("validation must reject this file")
        )
    }

    #[test]
    fn full_example_parses_and_validates() {
        let cfg = parse(&example()).expect("the example file parses");
        assert_eq!(
            cfg.identity_file.as_deref(),
            Some(Path::new("/etc/irohif/node-key"))
        );
        assert_eq!(cfg.mesh.name, "home");
        assert_eq!(cfg.mesh.peers.len(), 2);
        assert_eq!(cfg.settings.len(), 2);
        assert_eq!(cfg.settings.get("mdns").map(String::as_str), Some("off"));
        assert_eq!(
            cfg.settings.get("firewall.enabled").map(String::as_str),
            Some("off")
        );

        let mesh = validate(&cfg, id_a()).expect("the example file validates");
        assert_eq!(mesh.name, "home");
        assert_eq!(mesh.my_name, "vec1");
        assert_eq!(
            mesh.peers,
            vec![
                StaticPeer {
                    name: "vec1".to_string(),
                    identity: id_a(),
                    exit_node: false,
                    exit_tor: false,
                },
                StaticPeer {
                    name: "vec2".to_string(),
                    identity: id_b(),
                    exit_node: false,
                    exit_tor: false,
                },
            ]
        );
        assert_eq!(mesh.network_id, static_network_id("home"));
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let text = format!("extra = 1\n{}", example());
        let err = format!("{:#}", parse(&text).expect_err("unknown fields are errors"));
        assert!(err.contains("unknown field"), "{err}");
        assert!(err.contains("extra"), "{err}");
    }

    #[test]
    fn unknown_peer_field_is_rejected() {
        let text = example().replace(
            &format!("key = \"{KEY_B}\""),
            &format!("key = \"{KEY_B}\"\nextra = 1"),
        );
        let err = format!("{:#}", parse(&text).expect_err("unknown fields are errors"));
        assert!(err.contains("unknown field"), "{err}");
        assert!(err.contains("extra"), "{err}");
    }

    #[test]
    fn bad_peer_key_names_the_peer() {
        let text = example().replace(KEY_A, "ssh-ed25519 not-base64");
        let err = validate_error(&text, id_a());
        assert!(err.contains("vec1"), "{err}");
        assert!(err.contains("invalid SSH public key"), "{err}");
    }

    #[test]
    fn duplicate_peer_name_is_rejected() {
        let text = example().replace("name = \"vec2\"", "name = \"vec1\"");
        let err = validate_error(&text, id_a());
        assert!(err.contains("vec1"), "{err}");
        assert!(err.contains("more than once"), "{err}");
    }

    #[test]
    fn duplicate_peer_key_names_both_peers() {
        let text = example().replace(KEY_B, KEY_A);
        let err = validate_error(&text, id_a());
        assert!(err.contains("vec1"), "{err}");
        assert!(err.contains("vec2"), "{err}");
        assert!(err.contains("same key"), "{err}");
    }

    #[test]
    fn my_id_must_be_in_the_peer_list() {
        let err = validate_error(&example(), static_network_id("unlisted"));
        assert!(
            err.contains("is not in the peer list of mesh home"),
            "{err}"
        );
        assert!(err.contains("ssh-ed25519 "), "{err}");
    }

    #[test]
    fn invalid_peer_hostname_is_rejected() {
        let text = example().replace("name = \"vec2\"", "name = \"Bad Name\"");
        let err = validate_error(&text, id_a());
        assert!(err.contains("Bad Name"), "{err}");
        assert!(err.contains("not a valid hostname"), "{err}");
    }

    #[test]
    fn invalid_mesh_name_is_rejected() {
        let text = example().replace("name = \"home\"", "name = \"Home Net\"");
        let err = validate_error(&text, id_a());
        assert!(err.contains("Home Net"), "{err}");
        assert!(err.contains("invalid mesh name"), "{err}");
    }

    #[test]
    fn unknown_setting_is_rejected() {
        let text = example().replace("mdns = \"off\"", "bogus = \"off\"");
        let err = validate_error(&text, id_a());
        assert!(err.contains("unknown setting"), "{err}");
        assert!(err.contains("bogus"), "{err}");
        // The error lists what may be set.
        assert!(err.contains("firewall.enabled"), "{err}");
    }

    #[test]
    fn per_network_setting_is_rejected() {
        let text = example().replace("mdns = \"off\"", "\"net.ephemeral-ttl\" = \"3600\"");
        let err = validate_error(&text, id_a());
        assert!(err.contains("net.ephemeral-ttl"), "{err}");
        assert!(err.contains("per-network"), "{err}");
    }

    /// [`example`] with `[mesh] transport = <mode>`.
    fn example_with_transport(mode: &str) -> String {
        example().replace(
            "name = \"home\"",
            &format!("name = \"home\"\ntransport = {mode:?}"),
        )
    }

    #[test]
    fn mesh_transport_is_absent_by_default() {
        let cfg = parse(&example()).expect("the example file parses");
        assert_eq!(
            cfg.mesh.transport, None,
            "an absent transport key is the default transport"
        );
    }

    #[test]
    fn mesh_transport_spellings_parse() {
        assert_eq!(
            parse(&example_with_transport("tor"))
                .expect("the file parses")
                .mesh
                .transport,
            Some(TransportMode::Tor)
        );
        // The explicit spelling of the default parses, and validation folds it
        // back to `None`, which is what the rest of the daemon reads.
        let cfg = parse(&example_with_transport("default")).expect("the file parses");
        assert_eq!(cfg.mesh.transport, Some(TransportMode::Default));
        assert_eq!(
            validate(&cfg, id_a())
                .expect("the file validates")
                .transport,
            None,
            "`default` and an absent key are the same transport"
        );
    }

    #[test]
    fn unknown_mesh_transport_is_rejected() {
        let text = example_with_transport("onion");
        let err = format!(
            "{:#}",
            parse(&text).expect_err("an unknown transport is an error")
        );
        assert!(err.contains("unknown transport"), "{err}");
        assert!(err.contains("onion"), "{err}");
        // The error lists what the file accepts.
        assert!(err.contains("\"tor\""), "{err}");
        assert!(err.contains("\"default\""), "{err}");
    }

    /// With the feature on, `transport = "tor"` survives validation and lands in
    /// the saved network, which is the field `bootstrap` reads to build the
    /// endpoint with the Tor transport.
    #[cfg(feature = "tor")]
    #[test]
    fn tor_transport_reaches_the_validated_mesh_and_the_saved_network() {
        let _dir = crate::config::TestConfigDir::new();
        let cfg = parse(&example_with_transport("tor")).expect("the file parses");
        let mesh = validate(&cfg, id_a()).expect("the file validates");
        assert_eq!(mesh.transport, Some(TransportMode::Tor));

        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert_eq!(net.transport, Some(TransportMode::Tor));
    }

    /// The default transport is saved as `None`, whatever the file calls it.
    #[test]
    fn default_transport_is_saved_as_none() {
        let _dir = crate::config::TestConfigDir::new();
        for text in [example(), example_with_transport("default")] {
            let cfg = parse(&text).expect("the file parses");
            let mesh = validate(&cfg, id_a()).expect("the file validates");
            assert_eq!(mesh.transport, None);
            apply(&cfg, &mesh).expect("apply succeeds");
            let net = config::load().expect("load").networks.remove(0);
            assert_eq!(net.transport, None);
        }
    }

    /// A build without the feature refuses the file at startup instead of
    /// running a mesh that has no onion service.
    #[cfg(not(feature = "tor"))]
    #[test]
    fn tor_transport_is_refused_without_the_tor_feature() {
        let err = validate_error(&example_with_transport("tor"), id_a());
        assert!(err.contains("needs a build with Tor support"), "{err}");
        assert!(err.contains("`tor` feature"), "{err}");
        assert!(err.contains("irohif-tor"), "{err}");
        assert!(
            err.contains("services.irohif.tor.transport.enable"),
            "{err}"
        );
    }

    /// A file whose `vec2` entry offers an exit node, without any `[exit]`
    /// section.
    fn exit_mesh() -> String {
        format!(
            r#"
[mesh]
name = "home"

[[mesh.peers]]
name = "vec1"
key = "{KEY_A}"

[[mesh.peers]]
name = "vec2"
key = "{KEY_B}"
exit_node = true
"#
        )
    }

    /// [`exit_mesh`] plus `[exit] use = <name>`.
    fn exit_mesh_using(name: &str) -> String {
        format!("{}\n[exit]\nuse = {name:?}\n", exit_mesh())
    }

    /// [`exit_mesh`] with vec2's entry also offering Tor egress.
    fn exit_tor_mesh() -> String {
        exit_mesh().replace("exit_node = true", "exit_node = true\nexit_tor = true")
    }

    /// [`exit_tor_mesh`] with a client section that asks for Tor.
    fn exit_tor_client() -> String {
        format!("{}\n[exit]\nuse = \"vec2\"\ntor = true\n", exit_tor_mesh())
    }

    #[test]
    fn exit_tor_parses_and_validates() {
        let cfg = parse(&exit_tor_client()).expect("the Tor file parses");
        assert!(!cfg.mesh.peers[0].exit_tor, "exit_tor defaults to false");
        assert!(cfg.mesh.peers[1].exit_tor);
        assert!(
            cfg.exit.as_ref().expect("an [exit] section").tor,
            "tor parses"
        );

        // The client: the gateway it names offers Tor, so the file validates
        // and the flag reaches the peer list the daemon runs on.
        let client = validate(&cfg, id_a()).expect("the client's file validates");
        assert_eq!(client.exit_use, Some(id_b()));
        assert!(client.peers[1].exit_tor);
        assert!(!client.peers[0].exit_tor);

        // The gateway's own file has no `[exit]`; it only offers.
        let gateway = parse(&exit_tor_mesh()).expect("the gateway's file parses");
        let gateway = validate(&gateway, id_b()).expect("the gateway's file validates");
        assert!(gateway.peers[1].exit_tor);
        assert_eq!(gateway.exit_use, None);
    }

    #[test]
    fn exit_tor_without_exit_node_is_rejected() {
        // vec1 offers no exit node at all, so it has nothing to route through
        // Tor either.
        let text = example().replace(
            &format!("key = \"{KEY_A}\""),
            &format!("key = \"{KEY_A}\"\nexit_tor = true"),
        );
        let err = validate_error(&text, id_a());
        assert!(err.contains("vec1"), "{err}");
        assert!(
            err.contains("exit_tor = true needs exit_node = true"),
            "{err}"
        );
    }

    #[test]
    fn exit_tor_without_an_exit_node_selected_is_rejected() {
        // Tor is how traffic leaves the gateway; with no gateway there is no
        // selection for it to be a property of.
        let text = format!("{}\n[exit]\ntor = true\n", exit_tor_mesh());
        let err = validate_error(&text, id_a());
        assert!(err.contains("exit tor = true"), "{err}");
        assert!(err.contains("needs `use`"), "{err}");
    }

    #[test]
    fn exit_tor_through_a_gateway_that_does_not_offer_it_is_rejected() {
        // vec2 is an exit node, but its entry says nothing about Tor: the node
        // would take the traffic and have no Tor client to hand it to.
        let text = format!("{}\n[exit]\nuse = \"vec2\"\ntor = true\n", exit_mesh());
        let err = validate_error(&text, id_a());
        assert!(err.contains("vec2"), "{err}");
        assert!(err.contains("does not offer Tor egress"), "{err}");
        assert!(err.contains("exit_tor = true"), "{err}");
    }

    #[test]
    fn exit_node_and_exit_use_parse() {
        let cfg = parse(&exit_mesh_using("vec2")).expect("the exit file parses");
        assert!(!cfg.mesh.peers[0].exit_node, "exit_node defaults to false");
        assert!(cfg.mesh.peers[1].exit_node);
        assert_eq!(
            cfg.exit,
            Some(ExitSection {
                use_peer: Some("vec2".to_string()),
                ..ExitSection::default()
            })
        );
        // No [exit] at all, and a [exit] without `use`, are both "direct
        // egress": the section is optional and so is the key in it.
        assert_eq!(parse(&exit_mesh()).expect("parses").exit, None);
        assert_eq!(
            parse(&format!("{}\n[exit]\n", exit_mesh()))
                .expect("an empty [exit] parses")
                .exit,
            Some(ExitSection::default())
        );
    }

    #[test]
    fn exit_flags_survive_validation() {
        let cfg = parse(&exit_mesh_using("vec2")).expect("the file parses");
        let mesh = validate(&cfg, id_a()).expect("the file validates");
        assert_eq!(mesh.exit_use, Some(id_b()));
        assert!(mesh.peers[1].exit_node);
        assert!(!mesh.peers[0].exit_node);
        // Without the section nothing is selected.
        let cfg = parse(&exit_mesh()).expect("the file parses");
        assert_eq!(validate(&cfg, id_a()).expect("validates").exit_use, None);
    }

    #[test]
    fn exit_use_of_an_unknown_peer_lists_the_peers() {
        let err = validate_error(&exit_mesh_using("ghost"), id_a());
        assert!(err.contains("ghost"), "{err}");
        assert!(err.contains("names no peer"), "{err}");
        assert!(err.contains("vec1, vec2"), "{err}");
    }

    #[test]
    fn exit_use_of_a_peer_that_is_not_an_exit_node_is_rejected() {
        // vec1 does not offer an exit node, and `id_b` is not it, so the
        // refusal is about the flag and not about this node.
        let err = validate_error(&exit_mesh_using("vec1"), id_b());
        assert!(err.contains("vec1"), "{err}");
        assert!(err.contains("does not offer an exit node"), "{err}");
        assert!(err.contains("exit_node = true"), "{err}");
    }

    #[test]
    fn exit_use_of_this_node_is_rejected() {
        // vec2 is the exit node here and also this node: routing through
        // itself would be a loop, so it is refused even though the flag is set.
        let err = validate_error(&exit_mesh_using("vec2"), id_b());
        assert!(err.contains("vec2"), "{err}");
        assert!(err.contains("names this node"), "{err}");
    }

    #[test]
    fn unknown_exit_field_is_rejected() {
        let text = format!("{}\n[exit]\nroute = \"vec2\"\n", exit_mesh());
        let err = format!("{:#}", parse(&text).expect_err("unknown fields are errors"));
        assert!(err.contains("unknown field"), "{err}");
        assert!(err.contains("route"), "{err}");
    }

    /// A file with only the given settings (the mesh and peer list of
    /// [`example`] unchanged), validated for `id_a`.
    fn mesh_without(settings: &str) -> (DeclarativeConfig, ValidatedMesh) {
        let text = format!(
            r#"
[mesh]
name = "home"

[[mesh.peers]]
name = "vec1"
key = "{KEY_A}"

[[mesh.peers]]
name = "vec2"
key = "{KEY_B}"

[settings]
{settings}
"#
        );
        let cfg = parse(&text).expect("the test file parses");
        let mesh = validate(&cfg, id_a()).expect("the test file validates");
        (cfg, mesh)
    }

    #[test]
    fn apply_replaces_networks_with_the_mesh_network() {
        let _dir = crate::config::TestConfigDir::new();
        config::save_network(&config::empty_network_config("old")).expect("save the stale network");

        let cfg = parse(&example()).expect("the example file parses");
        let mesh = validate(&cfg, id_a()).expect("the example file validates");
        apply(&cfg, &mesh).expect("apply succeeds");

        let loaded = config::load().expect("the config reloads");
        let names: Vec<&str> = loaded.networks.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["home"], "only the mesh network is left");
        let net = &loaded.networks[0];
        assert_eq!(net.my_hostname.as_deref(), Some("vec1"));
        assert_eq!(net.network_public_key, Some(static_network_id("home")));
        assert_eq!(net.static_peers, mesh.peers);
    }

    #[test]
    fn apply_resets_settings_the_file_omits() {
        let _dir = crate::config::TestConfigDir::new();
        config::update_settings(|app| {
            config::config_set(app, GlobalKey::Mdns, "off", true)?;
            Ok(())
        })
        .expect("set mdns off");
        assert!(!config::load().expect("load").mdns_enabled);

        // Not in the file: back to the default (on).
        let (cfg, mesh) = mesh_without("");
        apply(&cfg, &mesh).expect("apply succeeds");
        assert!(config::load().expect("load").mdns_enabled);

        // In the file: honoured.
        let (cfg, mesh) = mesh_without("mdns = \"off\"");
        apply(&cfg, &mesh).expect("apply succeeds");
        assert!(!config::load().expect("load").mdns_enabled);
    }

    #[test]
    fn apply_offers_exit_only_on_the_node_whose_entry_says_so() {
        let _dir = crate::config::TestConfigDir::new();

        // The gateway: its own peer entry carries the flag, and it has no
        // `[exit]`, so it offers to every peer in the file and routes nothing.
        let cfg = parse(&exit_mesh()).expect("the file parses");
        let mesh = validate(&cfg, id_b()).expect("the gateway's file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert_eq!(net.name, "home");
        assert_eq!(net.exit_allow, vec!["*"], "the file is the trust boundary");
        assert_eq!(net.exit_node_use, None);

        // A client: no offer of its own, routed through vec2's identity.
        let cfg = parse(&exit_mesh_using("vec2")).expect("the file parses");
        let mesh = validate(&cfg, id_a()).expect("the client's file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert!(
            net.exit_allow.is_empty(),
            "a node that is not an exit node offers nothing"
        );
        assert_eq!(net.exit_node_use, Some(id_b().to_string()));
    }

    #[test]
    fn apply_without_exit_fields_leaves_exit_state_unset() {
        let _dir = crate::config::TestConfigDir::new();
        let cfg = parse(&example()).expect("the example file parses");
        let mesh = validate(&cfg, id_a()).expect("the example file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert!(net.exit_allow.is_empty());
        assert_eq!(net.exit_node_use, None);
    }

    /// Both halves of Tor egress land where the rest of the daemon reads them:
    /// `[exit] tor` on the selection, and the node's own `exit_tor` as the offer
    /// a client's request is checked against.
    #[test]
    fn apply_sets_exit_tor_both_ways() {
        let _dir = crate::config::TestConfigDir::new();

        // The client: Tor rides the selection.
        let cfg = parse(&exit_tor_client()).expect("the file parses");
        let mesh = validate(&cfg, id_a()).expect("the client's file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert_eq!(net.exit_node_use, Some(id_b().to_string()));
        assert!(net.exit_node_tor, "the selection goes through Tor");
        assert!(!net.exit_tor_offer, "a client offers no Tor egress");

        // The gateway: the same flag on its own entry is the offer.
        let cfg = parse(&exit_tor_mesh()).expect("the file parses");
        let mesh = validate(&cfg, id_b()).expect("the gateway's file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert!(net.exit_tor_offer);
        assert!(
            !net.exit_node_tor,
            "a gateway routes nothing through itself"
        );

        // A file that says neither turns both off again, so a runtime `--tor`
        // does not outlive the next `irohif up` any more than the selection does.
        let cfg = parse(&exit_mesh_using("vec2")).expect("the file parses");
        let mesh = validate(&cfg, id_a()).expect("the client's file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert!(net.exit_node_use.is_some());
        assert!(!net.exit_node_tor, "the file does not ask for Tor");
        assert!(!net.exit_tor_offer);
    }

    /// A runtime `irohif exit-node use` is overwritten on the next start: the file
    /// is the source of truth, and a file with no `[exit]` says "direct".
    #[test]
    fn apply_clears_a_runtime_exit_selection_the_file_does_not_name() {
        let _dir = crate::config::TestConfigDir::new();
        let cfg = parse(&example()).expect("the example file parses");
        let mesh = validate(&cfg, id_a()).expect("the example file validates");
        apply(&cfg, &mesh).expect("apply succeeds");
        crate::config::update_network("home", |net| {
            net.exit_node_use = Some(id_b().to_string());
            Ok(())
        })
        .expect("save a runtime choice")
        .expect("the network exists");

        apply(&cfg, &mesh).expect("apply succeeds");
        let net = config::load().expect("load").networks.remove(0);
        assert_eq!(net.exit_node_use, None);
    }

    #[test]
    fn apply_resets_firewall_settings_but_keeps_rules() {
        let _dir = crate::config::TestConfigDir::new();
        let rule = firewall::default_icmp_rule();
        firewall::save_firewall(&firewall::FirewallConfig {
            rules: vec![rule.clone()],
            ..firewall::FirewallConfig::default()
        })
        .expect("save a firewall rule");
        assert!(!firewall::load_firewall().expect("load").disabled);

        let (cfg, mesh) = mesh_without("\"firewall.enabled\" = \"off\"");
        apply(&cfg, &mesh).expect("apply succeeds");

        let fw = firewall::load_firewall().expect("load");
        assert!(fw.disabled, "the file turns the firewall off");
        assert_eq!(fw.rules, vec![rule], "rules are not settings");
    }

    #[test]
    fn static_network_id_is_deterministic_and_mesh_specific() {
        let home = static_network_id("home");
        assert_eq!(home, static_network_id("home"));
        assert_ne!(home, static_network_id("work"));
        assert_eq!(
            EndpointId::from_bytes(home.as_bytes()).expect("a valid Ed25519 public key"),
            home
        );
    }
}
