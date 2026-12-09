# The `ray` daemon/CLI and `ray-cache` substituter, packaged.
#
# The source is a fileset rather than the whole checkout: the root crate, the
# two member crates it resolves by path, and the manifest/lock/build script are
# all the build reads. Keeping `tests/`, `changelogs/` and `.git` out of the
# store is what makes a rebuild cheap and the closure honest.
{ lib, rustPlatform }:
rustPlatform.buildRustPackage {
  pname = "rayfish";

  # `ray version` prints the manifest's version, so take it from there rather
  # than keeping a second copy here that can drift.
  version = (lib.importTOML ../Cargo.toml).package.version;

  # Cargo resolves the whole workspace before it builds anything, so every
  # member's manifest and sources have to be present even when only one
  # member's binary is wanted: a missing member is a resolution error, not a
  # skipped package.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      # `build.rs` stamps the git short SHA into the binary. There is no `.git`
      # in the store, so a packaged build reports `unknown` — which is what the
      # script is written to fall back to, not a failure.
      ../build.rs
      ../src
      # The workspace members, resolved by path from the root manifest: the
      # shared protocol types, and the mesh substituter.
      ../ray-proto
      ../ray-cache
    ];
  };

  # `allowBuiltinFetchGit` because the lock file pins git dependencies: the
  # iroh fork on github.com/rayfish/iroh and the patched noq on
  # github.com/rayfish/noq. Their revisions in `Cargo.lock` are the hash.
  cargoLock = {
    lockFile = ../Cargo.lock;
    allowBuiltinFetchGit = true;
  };

  # Both binaries, and only binaries: `--workspace` covers every member
  # (`ray-proto` has none, so the build produces `ray` and `ray-cache`), and
  # `--bins` leaves the libraries and their doctests out. The install hook
  # copies whatever executables the build left in `target/release`, so both
  # end up in `$out/bin`.
  cargoBuildFlags = [
    "--workspace"
    "--bins"
  ];

  # The test suite opens a TUN device and talks over the network to real peers;
  # neither exists in the build sandbox. The tests are run by `cargo test` in
  # the development shell, where both do.
  doCheck = false;

  meta = {
    description = "P2P mesh VPN powered by iroh: connect peers by cryptographic identity, not IP address";
    license = lib.licenses.mpl20;
    # The `ray` CLI and daemon is the entry point; `ray-cache` is the
    # substituter Nix points at, and is run as a service rather than by hand.
    mainProgram = "ray";
    platforms = lib.platforms.linux;
  };
}
