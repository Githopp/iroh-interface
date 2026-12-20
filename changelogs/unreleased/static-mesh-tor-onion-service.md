### Fixed

- With the Tor transport on (`transport = "tor"` in the mesh file, or
  `services.irohif.tor.transport.enable`), a node's onion service no longer
  disappears a moment after the daemon starts. The daemon closed its Tor control
  connection right after setup, and Tor removes an onion service when the
  connection that created it closes, so no peer could reach the node over Tor.
