# rayfish flake.
#
# Today this flake provides exactly one thing: a development shell, entered with
# `nix develop` (or `nix develop -c <cmd>`), that pins the Rust toolchain and the
# helpers the build/test commands need. It supports x86_64-linux and
# aarch64-linux only.
#
# A package build (`packages.<system>.default`) and a NixOS module for running
# the daemon are deliberately absent; later changes add them here.
{
  description = "rayfish: declarative peer-to-peer mesh VPN over iroh";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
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
