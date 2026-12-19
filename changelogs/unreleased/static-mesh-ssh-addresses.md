### Changed

- Mesh addresses are now derived from the node's key in its OpenSSH form, so a NixOS configuration can compute them. Every node's mesh address changes once.

### Added

- `irohif addr` shows the node id and mesh address for an SSH ed25519 public key.
