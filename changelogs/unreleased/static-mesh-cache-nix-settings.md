### Fixed

- A build survives a peer that vanishes in the middle of a download.
  `services.irohif-cache` now sets `nix.settings.fallback = true`, so Nix builds the
  path itself when no other cache has it. Before, the build stopped with an error.
- Nix uses a peer again soon after it comes back or finishes a build.
  `services.irohif-cache` sets `nix.settings.narinfo-cache-negative-ttl` to 60
  seconds. With the default of Nix, a path that was missing once was not asked for
  again for an hour.
- Both settings are defaults that your configuration can override. They apply to
  every substituter, because Nix has no such settings per cache.
