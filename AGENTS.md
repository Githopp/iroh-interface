# iroh-interface

This branch (static-mesh) is a Linux/NixOS-only fork reduced to a static, declarative mesh: the peer list is a file, generated from NixOS options. Android, Apple and Windows support has been removed. The dynamic membership code (coordinator, invites, pairing) is still in the tree, but it is hidden from the CLI and unused by a static network.

P2P mesh VPN over [iroh](https://iroh.computer). Peers are addressed by cryptographic identity, not IP; the overlay is IPv6-only (`200::/7`, derived from the identity).

## Code map

- `src/`: the `iroh-interface` core library and original Rust `irohif` CLI.
- `irohif-proto/`: shared protocol types, settings, and IPC encoding.
- `irohif-cache/`: the substituter router.
- `nix/`: the NixOS side.
  - `module.nix`: `services.irohif`.
  - `cache-module.nix`: `services.irohif-cache`.
  - `lib.nix`: the pure-Nix mesh address (`lib.meshAddress`, `lib.meshAddressFull`).
  - `package.nix`: the `irohif`/`irohif-cache` package, and the `withTor` build.
  - `tests/`: the NixOS VM tests (`mesh.nix`, `cache.nix`, `exit.nix`, `tor.nix`).
- `examples/flake.nix`: a commented consumer flake.
- The static-mesh core: `src/config/declarative.rs` (the `irohif daemon --config` file), `src/daemon/mesh/static_mesh.rs` (installing a static network), `StaticAcceptState` in `src/daemon/mesh/accept.rs` (the accept handler that seats a peer from the file and refuses the rest), `src/exit_node/tor.rs` (Tor egress rules).

Design reasoning lives in module docs, next to the code it constrains. Read those, not a copy here.

## Build & test

```bash
cargo -q build          # --features tor
cargo -q check --workspace --all-targets
cargo -q check --features tor
cargo -q clippy --workspace --all-targets -- -D warnings
cargo -q test --workspace
tests/e2e.sh <scenario> # shell, not cargo; see tests/e2e/README.md
nix fmt -- --check flake.nix nix/*.nix nix/tests/*.nix examples/flake.nix
nix build .#checks.x86_64-linux.vm-mesh  # also vm-cache, vm-exit, vm-tor
```

Benchmarks live in [rayfish/benchmarks](https://github.com/rayfish/benchmarks).

- For Rust changes, run `cargo fmt --all -- --check`, workspace Clippy with `--all-targets`, and tests for the affected crates before committing. Test the whole workspace when shared types or core behavior change.
- Always use `--workspace --all-targets` for `cargo check` and Clippy. A root-only check misses platform bridges and their tests.
- Use `cargo -q`. Keep build, clippy and test green at every step.
- The VM checks build the release package with fat LTO, out of the flake's git tree: they see what is committed, not the working directory. Commit first, or build `git+file:///abs/path/to/checkout?rev=<rev>`. They run on x86_64-linux only, with a hypervisor.

## Never

- **Never share an I/O resource (TUN, socket, stream) behind a `Mutex`.** Split read/write halves.
- **Never add a bespoke IPC message for a single setting.** Add a variant to `GlobalKey`/`FirewallKey`/`NetworkKey` (`irohif-proto/src/settings.rs`) plus its `apply`/`render` arms in `src/config/settings.rs` and a CLI arm. The enums are matched exhaustively, so a missing arm will not compile.
- **Never declare `--json` on the root command.** It goes on each command that renders JSON, with `global = true`.
- **Never let a non-daemon reader call `config::config_dir()`.** Use `config_dir_for_read` / `load_for_read`, which create nothing. An unprivileged `irohif` that resolves a home-directory path invents an empty config and then reports it as the daemon's.
- **Never change a wire struct without reading the Wire protocol section below.** Field order is the wire format. Incompatible changes need the corresponding ALPN bump in the same commit.

## Wire protocol

- ALPN negotiation is the compatibility gate for `irohif/{mesh,files,pair,connect,invite}/<v>`; there is no in-band version handshake.
- The mesh ALPN is `irohif/mesh/1` and `MESH_BACKWARDS_COMPAT` (`src/transport.rs`) is empty: a static mesh runs one build everywhere, so there is no rollout left to straddle and no older version is spoken. An incompatible change still bumps the version in the same commit, but keeps nothing of the previous one.
- Network messages and `canonical_group_bytes` use msgpack arrays (`rmp_serde::to_vec`). Adding, removing, retyping, or reordering fields requires the corresponding ALPN bump in the same commit. `#[serde(default)]` only lets a new reader accept an older, shorter array; old readers reject longer arrays.
- Never use `skip_serializing_if` on array-encoded wire structs: it shifts later fields. Reordering fields of the same type can silently swap their meaning.
- Changing `Member` also requires a mesh ALPN bump. Its array-encoded roster travels over the shared, unversioned `iroh_blobs` ALPN.
- Keep `identity::store_device_cert` and IPC on `to_vec_named`. Their stored certificates and local messages have no ALPN gate; named maps allow additive fields and safe `skip_serializing_if`.
- Keep the compatibility tests in `membership.rs` passing: short-array defaults, long-array rejection, and same-type field swaps.

## Conventions

- A bare `Mutex` means the std one; the `AsyncMutex` alias for tokio's is in `src/lib.rs`. Prefer channels, atomics, or `RwLock`/`ArcSwap` over either.
- The daemon runs as root and does the privileged work; clients are unprivileged. Authority is a per-request `SO_PEERCRED` UID check (`Daemon::check_authorized`), not the `0666` socket's permissions. Reads are open to any local user; mutations need root or `operator_uid`.
- IPC is one request, one response.
- An iroh handler that owns a connection and sends a final response must finish the send stream, then keep the connection alive with a bounded wait on `connection.closed()`. Do not return immediately after sending: dropping the connection can reset the stream before the peer reads the response.
- Logging is `tracing`, to stdout/stderr only: under systemd that is the journal, read with `journalctl -u irohif`. `RUST_LOG` overrides the default filter. The panic hook restores DNS then `abort()`s so the service manager restarts it.
- CLI help groups live in `src/cli/help.rs` (`PAGES`); a new command must join its page's groups or it appears nowhere. `about` is one line under 80 columns. `hide = true` also drops a command from tab completion.
- For the command surface read `irohif --help`, not a list here.

## Git

- Use conventional commit subjects (`feat`/`fix`/`docs`/...).
- For each user-visible change, add a new `changelogs/unreleased/<issue-or-branch>.md`
  with `### Added`, `### Changed`, `### Fixed`, `### Security`, or `### Performance`
  sections and Markdown bullets. Give each fragment a unique name. Write from
  the user's view and skip internal changes. Validate with
  `python3 scripts/changelog.py check` and preview with
  `python3 scripts/changelog.py pending`.
- Before tagging a stable release, run `python3 scripts/changelog.py freeze VERSION`
  with the version without its `v` prefix. Commit the updated `CHANGELOG.md` and
  fragment deletions so the tag includes the release notes.
- Keep `docs/` untracked. It holds local plans and specifications.

## Upstream

- `master` is an exact copy of upstream rayfish (https://github.com/rayfish/rayfish), and `static-mesh` is the working branch that starts from it. Nobody commits on `master`. Only the owner fetches and fast-forwards it: `git remote add upstream https://github.com/rayfish/rayfish.git` once, then `git fetch upstream` and `git switch master && git merge --ff-only upstream/master`. Agents never fetch, pull or push.
- To look for fixes worth taking: `git log --oneline master..upstream/master -- src ray-proto ray-cache` (upstream keeps the old directory names), and the `### Security` and `### Fixed` sections of upstream's CHANGELOG.md or release notes.
- To port one: `git cherry-pick -x <sha>` onto `static-mesh`. Conflicts come mostly from the removed platforms and the static-mesh rewrite, and also from lines with the old names; translate them with the name mapping (rayfish → irohif / iroh_interface, ray → irohif, ray-proto/ray-cache → irohif-proto/irohif-cache, rayfish0 → iroh0, .ray → .iroh, rayfish-mesh-v1 → irohif-mesh-v1). Most upstream commits (macOS, Windows, Android, packaging, the GUI, dynamic membership) do not apply and are skipped.
- `[patch.crates-io]` builds upstream's forks of iroh and noq. When upstream moves them, its Cargo.toml shows the new revisions.
