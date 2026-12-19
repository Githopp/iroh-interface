# The `irohif` daemon/CLI and `irohif-cache` substituter, packaged.
#
# The source is a fileset rather than the whole checkout: the root crate, the
# two member crates it resolves by path, and the manifest/lock/build script are
# all the build reads. Keeping `tests/`, `changelogs/` and `.git` out of the
# store is what makes a rebuild cheap and the closure honest.
#
# `withTor` builds the same binary with the `tor` Cargo feature, which is what a
# mesh carried over onion services and an exit node offering Tor egress need.
# It is an argument rather than a separate file so `override` can turn it on for
# one consumer — `services.irohif.tor.transport.enable` does exactly that.
{
  lib,
  rustPlatform,
  withTor ? false,
}:
rustPlatform.buildRustPackage {
  # Two builds of one version, distinguishable in a store path and in the unit's
  # ExecStart: the -tor suffix is the only thing that differs.
  pname = if withTor then "irohif-tor" else "irohif";

  # `irohif version` prints the manifest's version, so take it from there rather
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
      ../irohif-proto
      ../irohif-cache
    ];
  };

  # `allowBuiltinFetchGit` because the lock file pins git dependencies: the
  # iroh fork on github.com/rayfish/iroh and the patched noq on
  # github.com/rayfish/noq. Their revisions in `Cargo.lock` are the hash.
  cargoLock = {
    lockFile = ../Cargo.lock;
    allowBuiltinFetchGit = true;
  };

  # The `tor` feature cfg-gates the Tor transport and the exit node's Tor
  # egress, so the ordinary build links neither. `--workspace` selects the
  # members whose binaries are wanted; the feature belongs to the crates that
  # carry it, and Cargo enables it there for the same build.
  buildFeatures = lib.optional withTor "tor";

  # Both binaries, and only binaries: `--workspace` covers every member
  # (`irohif-proto` has none, so the build produces `irohif` and `irohif-cache`), and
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

  # A package cannot promise a feature it does not record, and a module that
  # was handed a derivation it may not `override` needs a way to check that the
  # build it got can carry the mesh over Tor at all. This is that way.
  passthru = {
    inherit withTor;
  };

  meta = {
    description = "P2P mesh VPN powered by iroh: connect peers by cryptographic identity, not IP address";
    license = lib.licenses.mpl20;
    # The `irohif` CLI and daemon is the entry point; `irohif-cache` is the
    # substituter Nix points at, and is run as a service rather than by hand.
    mainProgram = "irohif";
    platforms = lib.platforms.linux;
  };
}
