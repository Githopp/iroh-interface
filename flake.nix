# iroh-interface flake.
#
# What this flake provides:
#
#   devShells.<system>.default   the development shell, entered with
#                                `nix develop` (or `nix develop -c <cmd>`),
#                                pinning the Rust toolchain and the helpers the
#                                build/test commands need.
#   formatter.<system>           nixfmt, so `nix fmt` formats the Nix sources.
#   packages.<system>.irohif     the `irohif` daemon/CLI binary, also exposed as
#                                `packages.<system>.default`.
#                                `packages.<system>.irohif-tor` is the same
#                                version built with the `tor` Cargo feature: the
#                                mesh transport over onion services, and an exit
#                                node that offers Tor egress. The package takes
#                                `withTor`, so any build of it becomes that one
#                                with `.override { withTor = true; }`.
#   overlays.default             the same packages as an overlay, for a consumer
#                                that wants them in its own package set
#                                (`irohif` and `irohif-tor`).
#   lib                          pure-Nix mesh address helpers
#                                (`lib.meshAddress`, `lib.meshAddressFull`), so
#                                a declarative peer list can name a peer's
#                                address at evaluation time, without a daemon.
#   nixosModules.default         `services.irohif`: the mesh, its peers and its
#                                node settings declared in `configuration.nix`,
#                                with this flake's binary as the default
#                                package. Also `services.irohif-cache`: the mesh as
#                                a Nix binary cache, one always-up loopback
#                                substituter that asks the caches of the peers
#                                that are online. One import, both modules. Also
#                                exposed as `nixosModules.irohif`.
#   checks.<system>.mesh-address pins those helpers to the vectors the Rust
#                                derivation is tested against.
#   checks.x86_64-linux.vm-mesh  three NixOS VMs on a test VLAN: two peers that
#                                must reach each other over the mesh and by
#                                name, a port open on the mesh interface and
#                                nowhere else, a peer without the NixOS firewall
#                                that irohif's own must guard, and an intruder
#                                that must not get in.
#   checks.x86_64-linux.vm-cache two NixOS VMs: one serves its store to the mesh
#                                with harmonia, the other substitutes a path
#                                from it through `irohif-cache`. Builds go
#                                through when the serving peer drops off in the
#                                middle of a download and when it is gone, and
#                                Nix uses it again once it is back.
#   checks.x86_64-linux.vm-exit  three NixOS VMs on two VLANs: a gateway that
#                                offers itself as an exit node, a client that
#                                routes its internet traffic through it, and an
#                                internet host behind a router that reports who
#                                it sees. Also drives the runtime switch, away
#                                from the exit node and back, and asks the same
#                                gateway for Tor egress: no Tor network is
#                                needed, because a fake TransPort on the gateway
#                                is what the daemon's redirect has to reach.
#   checks.x86_64-linux.vm-tor   nine NixOS VMs on one VLAN: two mesh peers
#                                whose only path to each other is the Tor
#                                transport, over a private Tor network — three
#                                directory authorities and four relays — that
#                                the test brings itself, because the sandbox
#                                has no internet. The peers' VLAN firewalls let
#                                only the Tor VMs through, so no direct packet
#                                and no mDNS reaches the other peer.
#
# Supports x86_64-linux and aarch64-linux only; the VM test is wired for
# x86_64-linux, the one system its driver is sure to run on here.
{
  description = "iroh-interface: declarative peer-to-peer mesh VPN over iroh";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs, ... }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = lib.genAttrs systems;

      # One instance, shared by the `lib` output and the checks, so both read
      # the same derivation of an address.
      meshLib = import ./nix/lib.nix { inherit lib; };

      # `services.irohif`, with the helpers above so a peer list can name the
      # addresses the daemon will use, and this flake's binary as the default
      # `package`: a consumer importing `nixosModules.default` gets the mesh
      # running on this flake's build without also having to wire the overlay.
      # `services.irohif-cache` comes with it, from `nix/cache-module.nix`: the one
      # adoption path is a single import, and the cache module is useless
      # without the daemon beside it (it reads its peer list from the daemon's
      # socket, and defaults its own `package` to the daemon's).
      #
      # The package default is resolved here, inside the module system, because
      # the module itself is system-agnostic while `self.packages` is not: this
      # lookup is what makes the two systems below the ones a NixOS
      # configuration can be built for.
      nixosModule =
        { pkgs, lib, ... }:
        {
          imports = [
            (import ./nix/module.nix { irohifLib = meshLib; })
            (import ./nix/cache-module.nix)
          ];

          services.irohif.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
    in
    {
      # `lib`: the mesh address helpers, usable from any flake without a
      # system, e.g. when a peer list is built once per deploy.
      lib = meshLib;

      # `nixosModules.default`: the module above — `services.irohif` and, from
      # `nix/cache-module.nix`, `services.irohif-cache`. `irohif` is the same
      # module under its own name, for a configuration that spells every module
      # out instead of taking the default.
      nixosModules = {
        default = nixosModule;
        irohif = nixosModule;
      };

      # `overlays.default`: `irohif` in the consumer's package set, so
      # `pkgs.irohif` works after importing the overlay — and `irohif-tor`,
      # the same package built with the `tor` Cargo feature, for a consumer that
      # wants that build without the module's `tor.transport` overriding it
      # first.
      overlays.default = final: prev: {
        irohif = final.callPackage ./nix/package.nix { };
        irohif-tor = final.callPackage ./nix/package.nix { withTor = true; };
      };

      # `packages.<system>`: the built binary. `default` is the same derivation
      # under the name `nix build .` looks for. `irohif-tor` is that derivation
      # overridden into the Tor build: one version, two feature sets, and the
      # same `irohif` in both.
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          irohif = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit irohif;
          irohif-tor = irohif.override { withTor = true; };
          default = irohif;
        }
      );

      # `checks.<system>`: what `nix flake check` runs. `mesh-address` pins the
      # pure-Nix derivation to the vectors `derive_ipv6_is_pinned` in
      # `src/membership.rs` asserts on, plus synthetic group lists for the cases
      # a real key cannot produce (a leading, trailing or tied zero run). A
      # mismatch fails the build with both sides printed.
      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};

          # The two keys of the Rust test `derive_ipv6_is_pinned` in
          # `src/membership.rs`: one as the full public key line (comment
          # included) and one as the bare base64 blob, so both spellings the
          # helper accepts are covered.
          vec1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C vec1";
          vec2 = "AAAAC3NzaC1lZDI1NTE5AAAAIEsv+J9Sz0JY7rPvOSJsepnSW8eT147To1llBu95lha4";

          # Zero runs a real key cannot be relied on to produce, written as the
          # eight groups in order: the longest run wins, a single `0` group
          # stays `0`, the first of two equal runs is the one elided, and a run
          # can end the address.
          compress = groups: meshLib.compressZeroRuns (lib.splitString " " groups);
        in
        {
          mesh-address = pkgs.runCommand "mesh-address-check" { } ''
            check() {
              if [ "$2" != "$3" ]; then
                echo "mesh-address: $1: expected '$2', got '$3'" >&2
                exit 1
              fi
              echo "ok: $1"
            }

            # The pinned vectors. The uncompressed form is what nftables would
            # be handed, so it is pinned too.
            check "vector 1" \
              "2ac:7ac7:48c0:c095:656b:f3ae:3aa:52b3" \
              "${meshLib.meshAddress vec1}"
            check "vector 1, uncompressed" \
              "02ac:7ac7:48c0:c095:656b:f3ae:03aa:52b3" \
              "${meshLib.meshAddressFull vec1}"
            check "vector 2" \
              "204:68c:6655:e9ff:c458:2945:805b:bbad" \
              "${meshLib.meshAddress vec2}"

            # The compression on its own, without a key or a hash in the way.
            check "longest run" "2:0:0:1::3" "${compress "2 0 0 1 0 0 0 3"}"
            check "single zero group" "2:0:1:2:3:4:5:6" "${compress "2 0 1 2 3 4 5 6"}"
            check "first of two equal runs" "2::1:0:0:3:4" "${compress "2 0 0 1 0 0 3 4"}"
            check "trailing run" "2:1:1:1:1:1::" "${compress "2 1 1 1 1 1 0 0"}"

            touch $out
          '';
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          # `vm-mesh`: three VMs, the module under test on each, and the peers
          # and expected addresses declared in Nix. These two are the checks
          # that run the daemon and build a store inside a VM, so they need a
          # hypervisor and live where the driver is known to run: they are left
          # out of `nix flake check` elsewhere.
          vm-mesh = import ./nix/tests/mesh.nix {
            inherit pkgs lib meshLib;
            irohifModule = nixosModule;
          };

          # `vm-cache`: the same module plus `services.irohif-cache` on two VMs, one
          # serving its store to the mesh with harmonia and the other
          # substituting from it through the router, while the first one drops
          # off and comes back.
          vm-cache = import ./nix/tests/cache.nix {
            inherit pkgs lib meshLib;
            irohifModule = nixosModule;
          };

          # `vm-exit`: the same module with an exit node. Three VMs on two
          # VLANs — a gateway on both, a client that routes its internet traffic
          # through it, and an internet host behind a router that answers with
          # the address it saw — plus the runtime switch away and back, and then
          # the gateway's Tor egress, which a fake TransPort stands in for
          # because the sandbox has no Tor network.
          vm-exit = import ./nix/tests/exit.nix {
            inherit pkgs lib meshLib;
            irohifModule = nixosModule;
          };

          # `vm-tor`: the same module with `tor.transport.enable` on two peers.
          # Nine VMs on one VLAN — three directory authorities, four relays and
          # the two peers — because the sandbox has no internet and the test
          # brings its own private Tor network (the pinned nixpkgs recipe). The
          # peers' VLAN firewalls let only the Tor VMs through, so Tor is the
          # only path between them.
          vm-tor = import ./nix/tests/tor.nix {
            inherit pkgs lib meshLib;
            irohifModule = nixosModule;
          };
        }
      );

      # `devShells.<system>.default`: the development shell. Unchanged.
      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              rust-analyzer
              pkg-config
              python3
              jq
            ];

            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          };
        }
      );

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt);
    };
}
