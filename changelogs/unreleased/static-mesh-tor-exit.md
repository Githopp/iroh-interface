### Added

- Tor egress through an exit node. An exit node whose peer entry says
  `exit_tor = true` can send a client's internet traffic through its own Tor
  client; the client asks for it with `[exit] tor = true` in the mesh file or
  `irohif exit-node use <mesh> <peer> --tor`. `irohif exit-node status` shows whether
  the selection goes through Tor.
- A gateway redirects a Tor client's IPv4 TCP and DNS into its own Tor client
  (TransPort `127.0.0.1:9040`, DNSPort `127.0.0.1:9053`), refuses everything else
  from it, including IPv6, and remembers its Tor clients across restarts.
  `irohif exit-node status` lists them.
