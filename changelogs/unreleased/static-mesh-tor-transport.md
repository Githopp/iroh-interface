### Added

- `transport = "tor"` in the `[mesh]` section of the mesh file carries the mesh
  over Tor onion services as well, so peers meet through Tor when the direct
  paths and relays are not an option. It needs a build with the `tor` feature —
  `packages.irohif-tor` of the iroh-interface flake — which
  `services.irohif.tor.transport.enable` selects for you; a build without it
  refuses the file at startup instead of running a mesh with no onion service.
