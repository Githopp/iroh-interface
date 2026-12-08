### Changed

- Rootless mode (`ray rootless` with its SOCKS5 and HTTP proxies) is gone, and so are the global `--rootless` and `--system` flags: every `ray` command now talks to the one system daemon.
