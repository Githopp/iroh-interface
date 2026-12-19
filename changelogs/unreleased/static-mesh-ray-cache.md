### Added

- `irohif-cache` presents an irohif mesh to Nix as one binary cache: it answers
  `/nix-cache-info` itself, asks every online peer's cache for a narinfo at once
  and takes the first answer, and streams NARs back through `/peer/<name>/...`.
  Nix sees a substituter that stays up while peers come and go, and a path no
  peer has is an ordinary miss instead of a connection error.
