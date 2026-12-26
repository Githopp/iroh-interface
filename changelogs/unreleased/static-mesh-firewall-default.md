### Security

- With `networking.firewall.enable = false`, `services.irohif` now leaves irohif's
  own firewall on. It drops inbound TCP and UDP from the mesh. Before, both
  firewalls were off, so every peer could reach every port of the machine, and the
  module said nothing unless a firewall option was set. If you filter the mesh
  interface yourself, set `services.irohif.settings."firewall.enabled" = "off"`.
- `services.irohif-cache` warns when `serve.enable` is set with
  `networking.firewall.enable = false`, because the cache is then open to every
  network the machine is connected to, not only to the mesh.
