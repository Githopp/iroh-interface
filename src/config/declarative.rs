//! The declarative mesh file that a NixOS module generates, and that the
//! daemon reads at startup.
//!
//! It is the whole configuration of a static mesh: the node identity, the mesh
//! name, the peer list with each peer's SSH ed25519 public key, and node
//! settings by their `ray config` key names. The daemon only ever reads it;
//! every write goes to the ordinary config tree. Unknown fields are errors on
//! purpose: a typo in Nix must fail the daemon loudly at startup instead of
//! being silently ignored and quietly halving the mesh.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use iroh::EndpointId;
use ray_proto::settings::{FirewallKey, GlobalKey, NetworkKey};
use serde::Deserialize;

use super::{NetworkConfig, StaticPeer};
use crate::{config, firewall, hostname, ssh_key};

/// The file as it is written on disk.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeConfig {
    /// OpenSSH ed25519 private key used as the node identity.
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    pub mesh: MeshSection,
    /// Node settings by `ray config` key name (e.g. "mdns" = "off",
    /// "firewall.enabled" = "off").
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

/// The mesh this node belongs to.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSection {
    pub name: String,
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
}

/// A static mesh that passed validation: what the daemon can actually use.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedMesh {
    pub name: String,
    pub peers: Vec<StaticPeer>,
    pub my_name: String,
    pub network_id: EndpointId,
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
        peers.push(StaticPeer {
            name: peer.name.clone(),
            identity,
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
    })
}

/// Write the file's state into the daemon's own config store, so the rest of
/// the daemon reads it as usual instead of knowing about the file.
///
/// Fully declarative: what the file does not say is reset. A global or firewall
/// setting the file omits is applied with an empty value, which is exactly what
/// `ray config unset` does, and networks the file does not name are deleted.
/// Firewall *rules* are not settings and are left alone.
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
    // is the source of truth for this network.
    config::save_network(&NetworkConfig {
        name: mesh.name.clone(),
        my_hostname: Some(mesh.my_name.clone()),
        network_public_key: Some(mesh.network_id),
        static_peers: mesh.peers.clone(),
        ..NetworkConfig::default()
    })?;
    Ok(())
}

/// The node settings the declarative file may carry, comma-joined.
///
/// [`ray_proto::settings::key_list`] deliberately omits nothing, but its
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
            "rayfish static mesh network id v1",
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
identity_file = "/etc/rayfish/node-key"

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
            Some(Path::new("/etc/rayfish/node-key"))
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
                },
                StaticPeer {
                    name: "vec2".to_string(),
                    identity: id_b(),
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
