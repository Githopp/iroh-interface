### Fixed

- A peer that cannot deliver a path it offered no longer fails the build.
  `irohif-cache` now answers that the path is not there, so Nix goes on to the next
  cache or builds the path itself. Before, Nix got an error, retried it, and then
  stopped.
- A peer that goes silent during a download, for example because the machine went
  to sleep, no longer holds the build up for five minutes. `irohif-cache` ends the
  download after 30 seconds without data; `nar_stall_timeout_ms` in its
  configuration file changes that.
