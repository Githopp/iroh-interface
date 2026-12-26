# `services.irohif-cache`: the mesh's binary caches as one substituter Nix can
# always reach.
#
# Nix asks a substituter two questions and understands two answers: a narinfo,
# or a 404. It has no notion of "that cache is a mesh, and the peer that has the
# path may or may not be online". So this module does not point Nix at the peers.
# It runs `irohif-cache`, a loopback router that answers `/nix-cache-info` itself,
# asks the cache of every peer the local irohif daemon reports as connected,
# returns the first narinfo hit with its URLs rewritten to `/peer/<name>/...`,
# proxies the NARs, and answers 404 when no peer has the path.
#
# That is why the substituter below is a loopback address rather than a mesh one.
# The router is up as soon as its unit is, without a peer involved, and the set
# of peers it asks changes underneath it as the mesh comes and goes. Nix sees one
# cache that either has the path or does not, with one exception: a peer that
# vanishes in the middle of a download. Two Nix settings below cover that case
# and the peer that comes back later. The peers themselves are read from the
# daemon's status over its Unix socket, which any local user may read — so the
# router runs as an unprivileged `DynamicUser`, not as root.
#
# `serve.*` is the other half: this machine's own `/nix/store`, published to the
# mesh by harmonia, so that the nodes are both clients and servers of the same
# cache. Its port is opened on the mesh interface only; harmonia binds `[::]` and
# the NixOS firewall keeps it off every other interface.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.irohif-cache;

  # The file the router is started with. `irohif-cache --config` takes one TOML file
  # and rejects an unknown key, so a typo fails the unit at startup rather than
  # quietly routing to a default. `mesh` pins the peer list to the mesh the
  # irohif module declares, so a host that is in several networks does not ask
  # the caches of peers from the wrong one.
  configFile = (pkgs.formats.toml { }).generate "irohif-cache.toml" {
    listen = "127.0.0.1:${toString cfg.port}";
    inherit (cfg) priority peers;
    upstream_port = cfg.upstreamPort;
    narinfo_timeout_ms = cfg.narinfoTimeout;
    mesh = config.services.irohif.mesh.name;
  };
in
{
  options.services.irohif-cache = {
    enable = lib.mkEnableOption "the mesh as a Nix binary cache: a local substituter that asks the binary caches of online mesh peers";

    package = lib.mkOption {
      type = lib.types.package;
      default = config.services.irohif.package;
      defaultText = lib.literalMD "`services.irohif.package`";
      description = ''
        The package providing `irohif-cache`.

        It is the same package as the daemon's by default, since the two are
        built from one workspace: the `irohif` binary next to the daemon is the CLI
        an operator reads the mesh with, and `irohif-cache` is the substituter this
        module runs.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 5005;
      description = ''
        The port `irohif-cache` listens on, on `127.0.0.1` only.

        Loopback, deliberately: the router is Nix's local substituter, and the
        peers are reached the other way round — through the mesh, by the router
        itself. Nothing outside this machine connects to this port, so it is not
        opened in the firewall and does not need to be.

        Change it only to avoid a port that is already taken; the substituter
        entry this module writes points at whatever it says.
      '';
    };

    priority = lib.mkOption {
      type = lib.types.int;
      default = 30;
      description = ''
        The substituter priority, as `/nix-cache-info` advertises it and as
        `nix.settings.substituters` therefore ranks it.

        Lower is preferred: Nix asks the substituters in ascending priority and
        stops at the first that has the path. `https://cache.nixos.org` is 40,
        so 30 asks the mesh first — a path a peer has is fetched over the mesh
        and never leaves it, and only what no peer has goes to the internet.

        Keep it below 40 to keep that order. Above 40 would make the mesh a
        fallback, which is the opposite of what a local cache is for.
      '';
    };

    peers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "alpha"
        "beta"
      ];
      description = ''
        The peer names to ask, by the name `irohif status` shows them: the
        attribute names of `services.irohif.mesh.peers`, most likely.

        Empty, the default, asks every peer of the mesh that the daemon reports
        as connected — which is what a mesh of machines that trust each other
        wants, and it needs no maintenance as the mesh grows.

        Name a subset to keep a slow, metered or less trusted peer out of every
        narinfo lookup: a peer that is asked but slow costs each lookup up to
        `narinfoTimeout`, and one that is asked but should not be serves its
        store to this machine. A listed peer that is offline is simply not
        asked, so a stale list does not break anything.
      '';
    };

    narinfoTimeout = lib.mkOption {
      type = lib.types.int;
      default = 2000;
      description = ''
        How long one narinfo lookup may take per peer, in milliseconds.

        It bounds the whole exchange with that peer, the connection included. A
        peer that is connected but wedged (a hung cache, a stalled TCP window
        over the mesh) costs this much and no more before the router stops
        waiting on it and moves on; when no peer answers in time, the path is a
        404 and Nix tries the next substituter. The peer is then left out until
        it answers again, for 10 seconds at most, so that not every lookup of a
        build waits for it.

        The budget is per peer, and the peers are asked concurrently, so this is
        also the worst case for one lookup: 2000 is a couple of round trips over
        a healthy mesh and a short wait in front of the internet.
      '';
    };

    upstreamPort = lib.mkOption {
      type = lib.types.port;
      default = 5000;
      description = ''
        The port the binary cache listens on, on every peer.

        It has to be the same on every peer because the router builds each
        peer's address from the peer's mesh address and this port. Leave it at
        5000 unless the peers' caches are configured differently: 5000 is
        harmonia's default and `serve.port` here.
      '';
    };

    trustedPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "cache.example.com-1:base64blob" ];
      description = ''
        The public signing keys of the peers' caches, as
        `nix-store --generate-binary-cache-key` prints the `.public` half:
        `<name>:<base64>`.

        Added to `nix.settings.trusted-public-keys`, which is what decides
        whether Nix accepts a path a substituter offers. **Without the key of a
        peer's cache, every path from that peer is refused as unsigned** — the
        fetch itself succeeds and the build then fails, or silently rebuilds the
        path locally. One entry per cache you expect to substitute from,
        including this machine's own if it serves.

        The keys travel in the Nix daemon's configuration, which is readable by
        everyone; that is what they are for. The secret half stays on the node
        that signs (`serve.signKeyPaths`).
      '';
    };

    serve.enable = lib.mkEnableOption "serving this machine's `/nix/store` to the mesh with harmonia, so peers can substitute from it";

    serve.port = lib.mkOption {
      type = lib.types.port;
      default = 5000;
      description = ''
        The port harmonia listens on for the mesh: the port peers reach this
        machine's cache at.

        Keep it equal to the peers' `upstreamPort`, which is how they find it.
        5000 is Nix's own convention for a binary cache and harmonia's default.
      '';
    };

    serve.signKeyPaths = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      default = [ ];
      example = [ "/run/secrets/cache-key" ];
      description = ''
        The secret signing keys harmonia signs this machine's narinfos with,
        passed to `services.harmonia.cache.signKeyPaths`. Each is the `.secret`
        half of a key pair from `nix-store --generate-binary-cache-key`; the
        matching public key is what the peers list in their
        `trustedPublicKeys`.

        **Required when `serve.enable` is set.** A cache that does not sign is
        useless to a peer that checks signatures, and every Nix does: the peer
        would fetch the narinfo, refuse the path as unsigned, and rebuild it
        locally — the expensive way to learn that the mesh is not a cache.

        These are secrets, so keep them out of the world-readable store: a file
        under `/run/secrets` or whatever the machine's secret store is. Harmonia
        reads them through systemd credentials, under a `DynamicUser`, so root
        ownership with mode 0400 is enough.
      '';
    };

    serve.openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open `serve.port` on the mesh interface, and only there
        (`services.irohif.firewall.allowedTCPPorts`).

        Without it the port is closed to the peers and the mesh cache cannot be
        reached, so a node that serves normally wants this. The rule is the mesh
        interface's: harmonia binds `[::]`, which is every address on the
        machine, and the NixOS firewall is what keeps the cache off the LAN and
        off the internet — the port stays closed on every other interface, and
        only nodes in the peer list can reach it.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.services.irohif.enable;
        message = ''
          services.irohif-cache.enable is set, but services.irohif.enable is not.

          The router takes its peers from the irohif daemon's status over its Unix socket: without the daemon there are no peers, and the substituter would sit there answering 404 for every path. Enable services.irohif on this node, or drop services.irohif-cache.
        '';
      }
      {
        assertion = !cfg.serve.enable || cfg.serve.signKeyPaths != [ ];
        message = ''
          services.irohif-cache.serve.enable is set, but services.irohif-cache.serve.signKeyPaths is empty.

          A binary cache that does not sign its narinfos cannot be substituted from: Nix on the peers checks the signature of every path it accepts, refuses an unsigned one, and rebuilds it locally. Generate a key pair with `nix-store --generate-binary-cache-key cache.example.com-1 /run/secrets/cache-key.secret /run/secrets/cache-key.public`, point serve.signKeyPaths at the secret half and give the peers the public one in services.irohif-cache.trustedPublicKeys.
        '';
      }
    ];

    # irohif's own firewall filters the mesh interface and nothing else, so
    # without the NixOS firewall it cannot stand in for the rule that keeps
    # harmonia's `[::]` off the other networks.
    warnings = lib.optional (cfg.serve.enable && !config.networking.firewall.enable) ''
      services.irohif-cache.serve.enable is set, but networking.firewall.enable is false. harmonia listens on every address of this machine, so anyone on any network it is connected to can reach port ${toString cfg.serve.port} and download this machine's /nix/store. Enable networking.firewall, or block the port on every interface but ${config.services.irohif.interface} and lo with a rule of your own.
    '';

    # The mesh is the first substituter, before cache.nixos.org's implicit 40.
    # `mkBefore` rather than `mkForce`: a configuration that lists more
    # substituters adds them after this one, and one that wants a different
    # order can still say so.
    #
    # Two workarounds of the old "point Nix at a mesh address" setup are not
    # needed here, and they should not be copied back in: `connect-timeout` and
    # `download-attempts` exist for a substituter that may be unreachable, where
    # Nix would block on the connect and retry the download. This substituter is
    # on loopback and always up, and it only asks peers the daemon says are
    # connected — an offline peer is simply not asked, so a lookup that would
    # have timed out against a peer is a 404 here, immediately.
    nix.settings.substituters = lib.mkBefore [ "http://127.0.0.1:${toString cfg.port}" ];

    # `fallback` is needed. A peer that goes away in the middle of a download
    # leaves Nix with half a file, and no router can take that back. Nix then
    # tries the next substituter, but what the mesh shares is mostly what no
    # public cache has, and without `fallback` the build stops there ("some
    # substitutes for the outputs of derivation … failed"). With it, Nix builds
    # the path itself.
    nix.settings.fallback = lib.mkDefault true;

    # Nix remembers for an hour that a cache does not have a path, and does not
    # ask again. That suits a public cache. Here the answer changes whenever a
    # peer comes online or finishes a build, and Nix would go on building what
    # the peer already has. A minute is still long enough for one build not to
    # ask about the same path over and over. Nix has no such setting per
    # substituter, so this one covers cache.nixos.org too: a path that no cache
    # has costs one more small request per cache and build.
    nix.settings.narinfo-cache-negative-ttl = lib.mkDefault 60;

    # The peers' caches sign their narinfos; these are the keys that make Nix
    # accept them. `mkBefore` puts them ahead of the NixOS defaults without
    # dropping them.
    nix.settings.trusted-public-keys = lib.mkBefore cfg.trustedPublicKeys;

    systemd.services.irohif-cache = {
      description = "irohif mesh binary cache router";
      wantedBy = [ "multi-user.target" ];
      # The daemon's socket is the peer list, so the unit waits for it — but it
      # does not depend on the mesh being up: with no peers the router answers
      # 404, which is a working substituter. `network.target` is there for the
      # listener's own bind.
      after = [
        "irohif.service"
        "network.target"
      ];
      wants = [ "irohif.service" ];

      serviceConfig = {
        ExecStart = "${cfg.package}/bin/irohif-cache --config ${configFile}";

        # Unprivileged on purpose: the daemon's socket is readable by any local
        # user, so the router needs no uid of its own and no state to keep.
        DynamicUser = true;

        # Always, not `on-failure`: a substituter that stays down after a clean
        # exit would make every build on the machine fail, and the router has
        # nothing to lose by starting again.
        Restart = "always";
        RestartSec = 2;

        # No writes outside its own tmpfs, no home to read, no device to open:
        # the router reads a config file and a socket and speaks HTTP to the
        # mesh.
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;

        # AF_UNIX for the daemon's socket, AF_INET/AF_INET6 for the listener and
        # the peers' caches.
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];

        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
      };
    };

    # The serving half: this machine's store, published to the mesh by harmonia.
    services.harmonia.cache = lib.mkIf cfg.serve.enable {
      enable = true;
      inherit (cfg.serve) signKeyPaths;
      settings = {
        # `[::]` so the peers reach it at this machine's mesh address, and the
        # mesh firewall rule below is what keeps it off every other interface.
        bind = "[::]:${toString cfg.serve.port}";
        # The same ranking as the router advertises: harmonia tells the peers'
        # routers how to rank this cache, and the mesh should be asked first
        # from either direction.
        inherit (cfg) priority;
      };
    };

    # The cache's port on the mesh interface, and only there. The router's own
    # port is loopback and is not opened anywhere.
    services.irohif.firewall.allowedTCPPorts = lib.mkIf cfg.serve.openFirewall [ cfg.serve.port ];
  };
}
