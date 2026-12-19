### Added

- A flake for the declarative mesh: `packages.irohif` and
  `packages.irohif-tor` (the same build with the `tor` Cargo feature),
  `overlays.default`, `nixosModules.default`, and `lib.meshAddress` /
  `lib.meshAddressFull`, which derive a peer's address in pure Nix.
- `services.irohif` declares the mesh in `configuration.nix`: the peer list by
  SSH ed25519 host key, `interface`, `openFirewall`, per-interface
  `firewall.allowedTCPPorts` / `.allowedUDPPorts` / `.trusted`, and `settings`.
  The module writes the file `irohif daemon --config` reads and runs the daemon on
  it.
- Exit nodes are declared per peer (`mesh.peers.<name>.exitNode`) and selected
  with `exitNode.use`.
- Tor is declared on the same options: `mesh.peers.<name>.exitTor` and
  `exitNode.tor` for egress, `tor.exitEgress.enable` on the gateway that serves
  it, and `tor.transport.enable` for onion services carrying the mesh itself.
- `mullvad.enable` marks the mesh's own traffic with the conntrack mark Mullvad
  lets past its firewall, so peers stay reachable while Mullvad is connected.
- The module warns when the mesh's firewall options are set with
  `networking.firewall.enable = false`, and when `services.mullvad-vpn.enable`
  is on without `mullvad.enable`.
- `services.irohif-cache` makes the mesh Nix's substituter: one local, always-up
  cache that asks the caches of the peers that are online, ranked ahead of
  `cache.nixos.org` by `priority`, with `serve` publishing this machine's store
  through harmonia and `openFirewall` opening that port on the mesh interface
  only.
