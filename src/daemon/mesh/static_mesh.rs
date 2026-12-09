//! Static meshes: a network whose roster is a declarative file, not a signed
//! record.
//!
//! Every other network on this build is *coordinated*: one node holds the
//! network key, signs a `GroupBlob` into a pkarr record, and every peer
//! converges on it. A static mesh has no such authority. The NixOS side writes
//! the peer list (`NetworkConfig::static_peers`), gives the network an id that
//! nobody holds the secret for, and the daemon builds the roster from it at
//! startup.
//!
//! The membership machinery is otherwise the same one a member network uses, so
//! this module reuses it rather than growing a second implementation:
//!
//! - the roster is a `MemberList` in a `NetworkState`, which is what the data
//!   path, Magic DNS, the route map and the peer table all read;
//! - [`NetworkRegistry::install_network`] inserts the handle, publishes the
//!   names, seeds the routes and dials every peer;
//! - [`NetworkRegistry::seed_absent_members`] gives each peer a reconnect
//!   supervisor, so a node that is down is dialed again when it returns.
//!
//! What is *missing* is everything the signed record brought with it: there is
//! no group poller, no reconverge worker, no publisher, and the accept handler
//! is [`StaticAcceptState`], which seats a peer from the file and refuses the
//! rest. Nothing a peer sends can add, remove or re-role a member here — the
//! roster changes only when the file does, i.e. on a daemon restart.

use super::super::*;

impl NetworkRegistry {
    /// Start a saved static network from its declarative peer list.
    ///
    /// Local and fast: no handshake, no DHT lookup, nothing to wait for. That is
    /// why `connect_all_networks` awaits it inline, so `ray status` is correct
    /// the moment startup finishes.
    pub(crate) async fn restore_static_network(
        self: &Arc<Self>,
        net: &config::NetworkConfig,
    ) -> anyhow::Result<()> {
        let name = net.name.as_str();
        let key = net
            .network_public_key
            .context("static network has no network id")?;
        // Claim the name before touching anything: another path registering it
        // meanwhile owns it, and this restore is a no-op.
        let Some(_name_claim) = self.claim_registration(name) else {
            return Ok(());
        };
        let key_claim = self
            .claim_network_key(key)
            .with_context(|| format!("network '{name}' is already being joined or restored"))?;
        self.ensure_not_live(name, key)?;

        // The file is the roster, this node included. Everyone is a plain
        // member: there is no coordinator role to hold, and the names (not the
        // signed blob) are where hostnames come from.
        let mut members = MemberList::new();
        for peer in &net.static_peers {
            members.add(Member {
                identity: peer.identity,
                is_coordinator: false,
                hostname: Some(peer.name.clone()),
                user_identity: None,
                device_cert: None,
                last_seen: None,
                exit_node: false,
                exit_families: Default::default(),
            });
        }

        let mut state = NetworkState {
            group: GroupBlob {
                members: members.clone(),
                approved: Default::default(),
                suggested_firewall: Default::default(),
                name: Some(name.to_string()),
                reusable_keys: Default::default(),
                nullifiers: Default::default(),
            },
            snapshot: None,
            snapshot_commit: Arc::new(AsyncMutex::new(())),
            destroyed: false,
            converged_hash: None,
            unconfirmed_durable_hash: None,
            // Nobody holds the secret for a static network's id: it names the
            // mesh, it does not sign anything.
            network_secret_key: None,
            network_public_key: key,
            network_name: Some(name.to_string()),
            mode: GroupMode::Restricted,
            pending_suggestions: Vec::new(),
            pending: HashMap::new(),
            // No record, so no replay floor to keep.
            last_record_timestamp: None,
            last_published_record: None,
        };
        state.refresh_snapshot();
        let state: SharedNetworkState = Arc::new(std::sync::RwLock::new(state));

        let installed = self
            .install_network(NetworkInstall {
                name,
                network_key: key,
                state,
                cancel: self.shutdown_token.child_token(),
                invite_lock: Arc::new(AsyncMutex::new(())),
                incompatible: None,
                // No record authority: a static network publishes nothing.
                authority: None,
                // `static_roster` registers the static handler instead of a
                // worker; there is nothing to reconverge on.
                reconverge_worker: None,
                my_hostname: net.my_hostname.as_deref(),
                dial: Some(MemberDial {
                    my_hostname: net.my_hostname.clone(),
                }),
                key_claim: &key_claim,
                static_roster: true,
            })
            .await;
        anyhow::ensure!(installed, "static network '{name}' is already live");

        self.seed_absent_members(name, &members);
        tracing::info!(network = %name, peers = members.len(), "started static mesh");
        Ok(())
    }
}
