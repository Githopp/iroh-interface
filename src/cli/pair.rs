//! CLI device-pairing handlers: pair, accept.

use crate::*;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct PairedDevicesOutput<'a>(&'a [ipc::PairedDeviceInfo]);

impl DisplayOut for PairedDevicesOutput<'_> {
    fn print_human(&self) {
        if self.0.is_empty() {
            println!("\n  {}\n", style::faint("no paired devices"));
            return;
        }
        let rows = self
            .0
            .iter()
            .map(|d| {
                let host = d
                    .hostname
                    .as_deref()
                    .map_or_else(|| "—".to_string(), |h| style::printable(h).into_owned());
                let nets = if d.networks.is_empty() {
                    "—".to_string()
                } else {
                    d.networks.join(", ")
                };
                vec![
                    layout::Cell::new(host.clone(), style::value(&host)),
                    layout::Cell::new(d.short_id.clone(), style::rose(&d.short_id)),
                    layout::Cell::new(nets.clone(), style::faint(&nets)),
                ]
            })
            .collect();
        println!();
        print!("{}", table(&["device", "id", "networks"], rows, 2));
        println!(
            "\n  {}",
            style::faint("revoke one with: irohif unpair <device>")
        );
    }
}

/// `irohif pair` on the primary: the ticket for the other device.
#[derive(serde::Serialize)]
struct PairingTicketOutput {
    ticket: String,
}

impl DisplayOut for PairingTicketOutput {
    fn print_human(&self) {
        let ticket = &self.ticket;
        println!("Pairing ticket: {ticket}");
        println!();
        qr2term::print_qr(ticket).ok();
        println!();
        println!("On the other device, run:");
        println!("  irohif pair {ticket}");
        println!();
        println!("Waiting for device to connect (this ticket expires in 5 minutes)...");
    }
}

/// `irohif pair <ticket>`: the user identity this device now holds a cert for.
#[derive(serde::Serialize)]
struct PairedOutput {
    user_identity: String,
}

impl DisplayOut for PairedOutput {
    fn print_human(&self) {
        println!("Paired successfully!");
        println!("  User identity: {}", self.user_identity);
        println!("  Device certificate stored.");
        println!();
        println!("This device will present its certificate when joining networks.");
    }
}

pub(crate) async fn cmd_pair(action: Option<PairAction>, ticket: Option<String>) -> Result<()> {
    // The bare ticket is shorthand for `irohif pair accept <ticket>`, so with a
    // subcommand it would be dropped without a word.
    anyhow::ensure!(
        action.is_none() || ticket.is_none(),
        "a pairing ticket cannot be combined with a pair subcommand; \
         use `irohif pair <ticket>` or `irohif pair accept <ticket>`"
    );
    match (action, ticket) {
        // `irohif pair <ticket>` shorthand
        (None, Some(ticket)) | (Some(PairAction::Accept { ticket }), _) => {
            ipc_pair_accept(&ticket).await
        }
        // `irohif pair list`
        (Some(PairAction::List), _) => ipc_pair_list().await,
        // `irohif pair`: start pairing on primary device
        (None, None) => ipc_pair_start().await,
    }
}

pub(crate) async fn ipc_pair_start() -> Result<()> {
    let resp = ipc_request(ipc::IpcMessage::StartPairing).await?;
    match resp {
        // The daemon handles the pairing asynchronously via the accept loop.
        // We could poll for completion, but the daemon logs when it happens.
        // For now, just tell the user it's ready.
        ipc::IpcMessage::PairingTicket { ticket } => printout(&PairingTicketOutput { ticket })?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_pair_accept(ticket: &str) -> Result<()> {
    let (endpoint_id, secret) = iroh_interface::control::decode_pairing_ticket(ticket)?;
    let secret = secret.to_vec();

    let resp = ipc_request(ipc::IpcMessage::PairWithDevice {
        endpoint_id,
        secret,
    })
    .await?;
    match resp {
        ipc::IpcMessage::PairingComplete { user_identity } => printout(&PairedOutput {
            user_identity: user_identity.to_string(),
        })?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_pair_list() -> Result<()> {
    match ipc_request(ipc::IpcMessage::ListPairedDevices).await? {
        ipc::IpcMessage::PairedDevices { devices } => printout(&PairedDevicesOutput(&devices))?,
        other => fail_reply("error", other),
    }
    Ok(())
}

pub(crate) async fn ipc_unpair(device: &str) -> Result<()> {
    ipc_mutate(ipc::IpcMessage::Unpair {
        device: device.to_string(),
    })
    .await
}

// ---------------------------------------------------------------------------
// Service install/uninstall
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_ticket_with_a_subcommand_is_rejected() {
        let cli = Cli::try_parse_from(["irohif", "pair", "ticket", "list"]).unwrap();
        let Command::Pair { action, ticket, .. } = cli.command else {
            panic!("wrong command");
        };
        let error = cmd_pair(action, ticket).await.unwrap_err();
        assert!(error.to_string().contains("cannot be combined"), "{error}");
    }

    #[test]
    fn pairing_results_serialize_for_json() {
        let ticket = PairingTicketOutput {
            ticket: "ticket".into(),
        };
        assert_eq!(
            serde_json::to_value(&ticket).unwrap(),
            serde_json::json!({ "ticket": "ticket" })
        );
        let paired = PairedOutput {
            user_identity: "identity".into(),
        };
        assert_eq!(
            serde_json::to_value(&paired).unwrap(),
            serde_json::json!({ "user_identity": "identity" })
        );
    }
}
