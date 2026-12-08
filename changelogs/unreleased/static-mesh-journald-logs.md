### Changed

- The daemon no longer writes its own log files and `ray logs` was removed. Read logs with `journalctl -u rayfish`, and set `RUST_LOG` for more detail.
