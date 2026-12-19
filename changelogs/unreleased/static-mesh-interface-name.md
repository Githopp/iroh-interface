### Changed

- The mesh interface is now always named `iroh0` by default, instead of
  taking the next free `rayfishN` index. The name is fixed so firewall rules can
  name the device; `irohif config set interface <name>` changes it (a restart
  applies it).
