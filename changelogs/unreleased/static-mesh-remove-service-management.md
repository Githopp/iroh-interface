### Changed

- `irohif install`, `irohif uninstall`, `irohif start`, `irohif stop` and `irohif restart` were removed, and `irohif up` no longer installs a service; the NixOS module (or `contrib/irohif.service`) runs the daemon.
