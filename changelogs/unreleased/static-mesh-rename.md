### Changed

- The project is now called iroh-interface, and its short name is `irohif`.
  The command `ray` is now `irohif` and `ray-cache` is now `irohif-cache`. The
  NixOS options are `services.irohif` and `services.irohif-cache`, with systemd
  units of the same names. The Nix packages are `irohif` and `irohif-tor`.
- Paths and variables follow the new name: `/etc/irohif`, `/var/lib/irohif`,
  the socket `/var/run/irohif/irohif.sock`, and the `IROHIF_` prefix for
  environment variables such as `IROHIF_CONFIG_DIR`.
- The mesh interface is `iroh0` by default instead of `rayfish0`, and Magic DNS
  names end in `.iroh` (`<peer>.<mesh>.iroh`) instead of `.ray`.
- Every mesh address changes: it is now derived from `irohif-mesh-v1:` instead of
  `rayfish-mesh-v1:`. The mesh protocol is `irohif/mesh/1`, so a node on this
  version does not connect to one on an older version. Update every node at
  once, and regenerate firewall rules and host entries that name mesh
  addresses.
- The relay and discovery preset `rayfish` keeps its name: it still selects the
  servers that upstream rayfish runs.
