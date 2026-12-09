### Changed

- `ray install`, `ray uninstall`, `ray start`, `ray stop` and `ray restart` were removed, and `ray up` no longer installs a service; the NixOS module (or `contrib/rayfish.service`) runs the daemon.
