### Added

- Tor egress through an exit node. An exit node whose peer entry says
  `exit_tor = true` can send a client's internet traffic through its own Tor
  client; the client asks for it with `[exit] tor = true` in the mesh file or
  `ray exit-node use <mesh> <peer> --tor`. `ray exit-node status` shows whether
  the selection goes through Tor.
- A gateway redirects a Tor client's IPv4 TCP and DNS into its own Tor client
  (TransPort `127.0.0.1:9040`, DNSPort `127.0.0.1:9053`), refuses everything else
  from it, including IPv6, and remembers its Tor clients across restarts.
  `ray exit-node status` lists them.

### Changed

- The mesh protocol is now version 8 and older versions are no longer spoken:
  every node of a mesh must run this release.
