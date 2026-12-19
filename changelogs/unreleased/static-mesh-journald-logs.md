### Changed

- The daemon no longer writes its own log files and `irohif logs` was removed. Read logs with `journalctl -u irohif`, and set `RUST_LOG` for more detail.
