# The `ray` daemon/CLI binary, packaged.
#
# The source is a fileset rather than the whole checkout: the root crate, the
# shared protocol crate it resolves by path, and the manifest/lock/build script
# are all the build reads. Keeping `tests/`, `changelogs/` and `.git` out of the
# store is what makes a rebuild cheap and the closure honest.
{ lib, rustPlatform }:
rustPlatform.buildRustPackage {
  pname = "rayfish";

  # `ray version` and `ray report` print the manifest's version, so take it from
  # there rather than keeping a second copy here that can drift.
  version = (lib.importTOML ../Cargo.toml).package.version;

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
      # The workspace member, resolved by path from the root manifest.
      ../ray-proto
    ];
  };

  # `allowBuiltinFetchGit` because the lock file pins git dependencies: the
  # iroh fork on github.com/rayfish/iroh and the patched noq on
  # github.com/rayfish/noq. Their revisions in `Cargo.lock` are the hash.
  cargoLock = {
    lockFile = ../Cargo.lock;
    allowBuiltinFetchGit = true;
  };

  # Only the binary: the library has no consumer outside this package, and
  # `required-features` on the `ray` target already pulls `desktop` in.
  cargoBuildFlags = [
    "--bin"
    "ray"
  ];

  # The test suite opens a TUN device and talks over the network to real peers;
  # neither exists in the build sandbox. The tests are run by `cargo test` in
  # the development shell, where both do.
  doCheck = false;

  meta = {
    description = "P2P mesh VPN powered by iroh: connect peers by cryptographic identity, not IP address";
    license = lib.licenses.mpl20;
    mainProgram = "ray";
    platforms = lib.platforms.linux;
  };
}
