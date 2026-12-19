//! CLI handler for `irohif open <uri>`: dispatches a `irohif://` deep link to
//! the same join/pair paths the plain `irohif join`/`irohif pair` subcommands use.

use crate::*;
use iroh_interface::deeplink::{IrohifLink, parse_irohif_uri};

/// A link carries no flags, so it joins the way a bare `irohif join <code>` does.
const JOIN_AUTO_ACCEPT_FIREWALL: bool = false;

pub(crate) async fn cmd_open(uri: &str) -> Result<()> {
    match parse_irohif_uri(uri)? {
        IrohifLink::Join(code) => {
            ipc_join(
                &code,
                None,
                None,
                false,
                JOIN_AUTO_ACCEPT_FIREWALL,
                true,
                None,
            )
            .await
        }
        IrohifLink::Pair(ticket) => ipc_pair_accept(&ticket).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_links_use_the_plain_join_defaults() {
        let cli = Cli::try_parse_from(["irohif", "join", "code"]).unwrap();
        match cli.command {
            Command::Join {
                auto_accept_firewall,
                tor,
                ..
            } => {
                assert_eq!(auto_accept_firewall, JOIN_AUTO_ACCEPT_FIREWALL);
                assert!(!tor);
            }
            _ => panic!("wrong command"),
        }
    }
}
