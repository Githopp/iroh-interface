//! CLI service handlers: up, and the settings it persists.

use crate::*;
use ipc::NodeKey;
use iroh_interface::config::AppConfig;
use iroh_interface::config::settings::{apply_firewall, apply_global};
use iroh_interface::firewall::FirewallConfig;
use std::str::FromStr;

/// A validated assignment using the same keys and values as `irohif config set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpSetting {
    key: NodeKey,
    value: String,
}

impl FromStr for UpSetting {
    type Err = String;

    fn from_str(assignment: &str) -> Result<Self, Self::Err> {
        let (key, value) = assignment.split_once('=').unwrap_or((assignment, "on"));
        let key = key.parse::<NodeKey>()?;
        let validation = match key {
            // Peer names need the daemon's registry to resolve them.
            NodeKey::Global(key) if key.is_peer_list() => Ok(()),
            NodeKey::Global(key) => apply_global(&mut AppConfig::default(), key, value, false),
            NodeKey::Firewall(key) => apply_firewall(&mut FirewallConfig::default(), key, value),
        };
        validation.map_err(|error| format!("{key}: {error}"))?;
        Ok(Self {
            key,
            value: value.to_owned(),
        })
    }
}

/// `irohif up`: activate the VPN.
///
/// With the daemon running (its service is started by whatever runs this host's
/// service manager), this is an unprivileged IPC call asking the daemon to bring
/// the TUN up, configure DNS, and reconnect networks.
///
/// Installing the service is not this command's business: the unit belongs to
/// the NixOS module, or to whoever copied `contrib/irohif.service` in. So when
/// no daemon answers, say so and point at the service manager rather than
/// writing a unit behind its back.
pub(crate) async fn cmd_up(hostname: Option<String>, settings: Vec<UpSetting>) -> Result<()> {
    if let Ok(mut stream) = ipc::connect().await {
        ipc::send(&mut stream, ipc::IpcMessage::Up { hostname }).await?;
        match ipc::recv(&mut stream).await? {
            ipc::IpcMessage::Ok { message } => {
                println!("{}", style::printable_lines(&message));
            }
            other => fail_reply("error", other),
        }
        return finish_up(settings).await;
    }

    eprintln!(
        "irohif daemon is not running. Start the irohif service with your service manager \
         (for example: systemctl start irohif)."
    );
    std::process::exit(1)
}

async fn finish_up(settings: Vec<UpSetting>) -> Result<()> {
    for setting in settings {
        ipc_mutate(crate::config_set(setting.key, setting.value)).await?;
    }
    Ok(())
}

#[cfg(test)]
mod up_setting_tests {
    use super::*;

    #[test]
    fn assignments_preserve_values_and_default_bare_keys_to_on() {
        for (assignment, expected) in [
            ("v4-bridge", "on"),
            ("v4-bridge=off", "off"),
            ("dns=partial", "partial"),
            ("download-dir=", ""),
            (
                "relay=https://relay.example/?option=value",
                "https://relay.example/?option=value",
            ),
            ("file-auto-accept-peers=build-box", "build-box"),
        ] {
            let setting: UpSetting = assignment.parse().unwrap();
            assert_eq!(setting.key.name(), assignment.split('=').next().unwrap());
            assert_eq!(setting.value, expected);
        }
    }
}
