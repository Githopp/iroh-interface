//! `irohif block`, `irohif unblock` and `irohif blocked`: the connect-channel block
//! list, kept in the `blocked` setting so it rides the generic settings path.

use crate::*;
use ipc::{GlobalKey, NodeKey};

#[derive(serde::Serialize)]
#[serde(transparent)]
struct BlockedOutput(Vec<String>);

impl DisplayOut for BlockedOutput {
    fn print_human(&self) {
        if self.0.is_empty() {
            println!("no blocked peers");
        }
        for peer in &self.0 {
            println!("{peer}");
        }
    }
}

/// Refuse a peer's connect requests and invitations.
pub(crate) async fn ipc_block(peer: &str) -> Result<()> {
    edit_peer_list(GlobalKey::Blocked, peer, false).await
}

/// Let a blocked peer reach this node again.
pub(crate) async fn ipc_unblock(peer: &str) -> Result<()> {
    edit_peer_list(GlobalKey::Blocked, peer, true).await
}

pub(crate) async fn ipc_blocked() -> Result<()> {
    printout(&BlockedOutput(peer_list(GlobalKey::Blocked).await?))
}

/// Add or remove one entry of a global peer list (`blocked`).
async fn edit_peer_list(key: GlobalKey, peer: &str, remove: bool) -> Result<()> {
    crate::ipc_mutate(crate::config_set(
        NodeKey::Global(key),
        crate::config::settings::peer_list_edit(peer, remove)?,
    ))
    .await
}

/// Read one settings row (the rendered value of a key).
async fn config_row(key: NodeKey) -> Result<String> {
    match ipc_request(ipc::IpcMessage::ConfigGet { key: Some(key) }).await? {
        ipc::IpcMessage::ConfigValues { rows } => {
            Ok(rows.into_iter().next().map(|(_, v)| v).unwrap_or_default())
        }
        other => fail_reply("error", other),
    }
}

/// Read a global peer list back as the individual identities it holds.
async fn peer_list(key: GlobalKey) -> Result<Vec<String>> {
    let row = config_row(NodeKey::Global(key)).await?;
    Ok(row
        .split(',')
        .filter(|peer| !peer.is_empty())
        .map(str::to_string)
        .collect())
}
