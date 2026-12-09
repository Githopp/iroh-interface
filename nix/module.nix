# `services.rayfish`: the daemon, with the mesh declared in NixOS.
#
# The module writes one file — `services.rayfish.configFile` — and runs
# `ray daemon --config <file>` on it. That file is the daemon's whole
# configuration: the node identity, the mesh name, the peer list with each
# peer's exit-node flag, the exit selection and the node settings. Everything
# around it is NixOS configuration: the firewall rules, the systemd unit, the
# TUN module, and Magic DNS over systemd-resolved.
#
# The peer list is written once and copied to every node. A static mesh has no
# coordinator, so each node's roster is that same list and each node appears in
# it under the name the other nodes use for it. The keys are OpenSSH ed25519
# public keys — the line in a node's `/etc/ssh/ssh_host_ed25519_key.pub` — and a
# peer's mesh address is derived from its key. That derivation is why the module
# takes the flake's pure-Nix helpers (`nix/lib.nix`) as `rayfishLib`:
# `mesh.peers.<name>.address` is an address that a firewall rule or an ssh
# config entry in the same configuration can interpolate, without a daemon to
# ask and without building anything.
#
# `nixosModules.default` of the rayfish flake already passes both arguments and
# pins this flake's binary as the default package. Importing the file directly
# is for an embedder that supplies its own:
#
#   imports = [ (import ./nix/module.nix { rayfishLib = ...; }) ];
{
  rayfishLib,
  defaultPackage ? null,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.rayfish;

  # A hostname-style label: what the daemon accepts for a mesh or a peer name
  # (`hostname::is_valid_hostname`) and what Magic DNS can put in front of
  # `.ray`. One leading and one trailing alphanumeric keep a hyphen out of
  # either end, and 63 characters is `HOST_NAME_MAX`.
  hostnameLabel = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$";

  # An interface name on Linux: `IFNAMSIZ - 1` characters, and only these.
  interfaceName = "^[A-Za-z0-9_.-]{1,15}$";

  # The SSH host key `services.openssh` generates: the identity a node has when
  # the configuration says nothing.
  defaultIdentityFile = "/etc/ssh/ssh_host_ed25519_key";

  # The `[settings]` table of the generated file: the user's settings, then the
  # module's own three.
  #
  # `"firewall.enabled"` and `"on-demand"` are defaults — a configuration that
  # sets either key in `settings` keeps what it wrote — while `interface` is the
  # module's: the firewall rules below are written against it and an assertion
  # refuses a setting that disagrees.
  #
  # `"firewall.enabled"` is off because the NixOS firewall guards the interface,
  # so rayfish's own is redundant.
  #
  # `"on-demand"` is off, the opposite of the daemon's own default, because a
  # static mesh keeps a connection to every peer in its list — and reconnects in
  # the background when one drops — rather than dialling a peer only once
  # traffic arrives. That is what makes `ray status` able to say who is online
  # right now, and it is what `ray-cache` reads to know which peers' binary
  # caches to ask: with on-demand on, every peer would look idle until something
  # sent it a packet, so a substituter would find no cache to ask, and the first
  # packet to a sleeping peer would pay for the dial.
  daemonSettings = {
    "firewall.enabled" = "off";
    "on-demand" = "off";
  }
  // cfg.settings
  // {
    inherit (cfg) interface;
  };

  # `exitNode.use`, when set, has to name a peer that offers an exit node. The
  # daemon refuses the file otherwise, and a NixOS configuration should fail at
  # build time rather than at the next daemon start.
  exitUseValid =
    cfg.exitNode.use == null
    || (
      builtins.hasAttr cfg.exitNode.use cfg.mesh.peers && cfg.mesh.peers.${cfg.exitNode.use}.exitNode
    );
in
{
  options.services.rayfish = {
    enable = lib.mkEnableOption "rayfish, a peer-to-peer mesh VPN whose peers are declared in this configuration";

    package = lib.mkOption {
      type = lib.types.package;
      default = if defaultPackage != null then defaultPackage else pkgs.rayfish;
      defaultText =
        if defaultPackage == null then
          lib.literalExpression "pkgs.rayfish"
        else
          lib.literalMD "the package the importer passed as `defaultPackage`";
      description = ''
        The `ray` package: the daemon the unit runs, and the CLI that
        `environment.systemPackages` puts on the machine.
      '';
    };

    identityFile = lib.mkOption {
      type = lib.types.str;
      default = defaultIdentityFile;
      example = "/etc/rayfish/node-key";
      description = ''
        The OpenSSH ed25519 **private** key this node is identified by — by
        default the machine's SSH host key, which `services.openssh` already
        generates.

        A node's identity is a key, not a name. The public half of this file
        (`ssh_host_ed25519_key.pub` for the default) is what the other nodes
        list under this node's name, and this node's mesh address is derived
        from it. Leave it at the default unless the machine should answer under
        an identity other than its SSH host key.

        The daemon runs as root and reads the file at every start: root has to
        be able to read it, and nothing else should. The file is a private key,
        so keep it out of the Nix store — a key inside the world-readable store
        is a key anyone on the machine can read.
      '';
    };

    mesh.name = lib.mkOption {
      type = lib.types.str;
      example = "home";
      description = ''
        The name of the mesh: a hostname-style label, the same on every node.

        It names two things. Magic DNS puts a peer at `<peer>.<mesh>.ray`, so
        this is the label before `.ray` — the part an operator types. The mesh's
        network id is derived from this name alone, so two nodes that spell it
        differently are on two different networks and cannot see each other,
        even with each other in their peer lists.
      '';
    };

    mesh.peers = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, config, ... }:
          {
            options = {
              key = lib.mkOption {
                type = lib.types.str;
                example = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C alpha";
                description = ''
                  The peer's OpenSSH ed25519 public key, as `ssh-keygen` writes
                  it: `ssh-ed25519 AAAA... [comment]`, or the bare base64 blob.
                  The comment is ignored.

                  This key is the peer's whole identity. Its mesh address is
                  derived from it, and the daemon only meshes with the keys in
                  this list — a peer that is not listed cannot join, however it
                  found the node. Copy the line from the peer's
                  `/etc/ssh/ssh_host_ed25519_key.pub`.
                '';
              };

              exitNode = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = ''
                  This peer offers internet access to the mesh.

                  Every node carries the same list, so the flag reads two ways.
                  On the named peer itself it is what turns that machine into a
                  gateway: the daemon enables forwarding and a NAT masquerade
                  (the nftables table `rayfish_exit`, and the forwarding
                  sysctls), and lets every peer in the file use it. On the other
                  nodes the same flag is what makes the peer *selectable* — by
                  `exitNode.use` here, or by `ray exit-node use <mesh> <peer>`
                  at runtime.

                  Setting it asserts that the gateway has both an IPv4 and an
                  IPv6 uplink. The offer this flag publishes is dual-stack, and
                  nothing on a static mesh ever probes the gateway's uplinks to
                  find out otherwise, so a gateway with one family leaves its
                  clients unable to reach the other.

                  A gateway is not a way onto its own LAN: the daemon refuses to
                  forward to private, documentation and on-link destinations.
                '';
              };

              address = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = rayfishLib.meshAddress config.key;
                defaultText = lib.literalMD "the mesh address derived from `key`";
                description = ''
                  `${name}`'s mesh address in the RFC 5952 text form `ray addr`
                  prints, derived from `key` at evaluation time.

                  It is what the mesh actually routes to, so it can be used in
                  the same configuration: a firewall rule, an ssh config entry,
                  a `ping6`.
                '';
              };

              addressFull = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = rayfishLib.meshAddressFull config.key;
                defaultText = lib.literalMD "`address` with all eight groups written out";
                description = ''
                  The same address with all eight groups written out and zero
                  padded, so there is no `::` to expand — the form `ip -6 addr`,
                  `ip -6 route` and an nftables rule take without ambiguity.
                '';
              };
            };
          }
        )
      );
      default = { };
      description = ''
        The nodes of the mesh, keyed by the name each one is known under: the
        attribute name is the peer's name, its `key` is the peer's OpenSSH
        ed25519 public key.

        Every node carries the same list, since a static mesh has no coordinator
        to hand out a roster. **This node must be in it too**, under the name
        the other nodes use for it: the daemon takes its own name from the entry
        whose key is its identity, and refuses to start when there is none. Two
        entries with the same key, or two with the same name, are refused the
        same way.

        The attribute name becomes a DNS label (`<peer>.<mesh>.ray`), so it has
        to be a hostname-style label, and a node's name is how the rest of the
        mesh addresses it and the name a firewall rule suggests.

        A peer's `exitNode` says whether it offers internet access: it is what
        makes that node a gateway and what lets `services.rayfish.exitNode.use`
        name it.
      '';
    };

    exitNode.use = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "alpha";
      description = ''
        The peer this machine's internet traffic leaves through: every
        non-mesh packet goes into the mesh interface and comes out of that
        peer's uplink. `null` — the default — is direct egress.

        The peer has to carry `mesh.peers.<name>.exitNode = true`, since a
        static mesh has no coordinator to record an offer and nothing probes the
        gateway to check one. It cannot be this node.

        LAN traffic stays local: the daemon routes the internet through the
        peer, not every destination, so a printer, a NAS or another host on the
        same LAN is still reached directly.

        This is the choice the daemon starts with. It can be changed at runtime
        with `ray exit-node use <mesh> <peer>` to switch the gateway, or
        `ray exit-node none <mesh>` for direct internet again, each followed by
        `ray up`. The file wins on the next start: the configured peer comes
        back.
      '';
    };

    interface = lib.mkOption {
      type = lib.types.str;
      default = "rayfish0";
      description = ''
        The TUN interface the daemon creates for the mesh.

        One name, used twice: it is the `interface` setting of the generated
        file, and it is the interface the firewall rules below are written
        against, so the two cannot drift apart.

        Linux allows 1-15 characters of ASCII letters, digits, `_`, `.` and `-`,
        and the name has to be free on the machine: two meshes on one host need
        two names.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open iroh's UDP port (41383) in `networking.firewall`, on all
        interfaces.

        Peers find each other over mDNS on the local network and the public
        discovery service, then connect directly. A direct connection needs this
        port reachable from outside; with it closed, the handshake is dropped
        and the peers fall back to a relay — the mesh still works, but the
        traffic takes the long way round and stops when the relay is
        unreachable.

        The daemon asks for 41383 and falls back to a random port when it is
        taken, so this rule only helps on a node that got the port it asked for.
      '';
    };

    firewall.allowedTCPPorts = lib.mkOption {
      type = lib.types.listOf lib.types.port;
      default = [ ];
      example = [
        22
        8080
      ];
      description = ''
        TCP ports to open on the mesh interface — and only there: the same port
        stays closed on the LAN and on the internet.

        This is how a service is published to the mesh: it listens on `::` (or
        on the mesh addresses), and this list lets the other nodes through the
        NixOS firewall. Nothing else on the machine becomes reachable.
      '';
    };

    firewall.allowedUDPPorts = lib.mkOption {
      type = lib.types.listOf lib.types.port;
      default = [ ];
      example = [ 51820 ];
      description = ''
        UDP ports to open on the mesh interface, and only there. The same idea
        as `firewall.allowedTCPPorts`, for a service that speaks UDP.
      '';
    };

    firewall.trusted = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Trust everything arriving on the mesh interface
        (`networking.firewall.trustedInterfaces`).

        Blunt: every port on this machine becomes reachable from every node in
        the peer list, including one that only ever meant to listen locally.
        Prefer `firewall.allowedTCPPorts` and `firewall.allowedUDPPorts` unless
        the whole mesh is trusted as much as the machine.
      '';
    };

    settings = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        mdns = "off";
        "firewall.default-out" = "deny";
      };
      description = ''
        Node settings, by the name `ray config` gives them: the `[settings]`
        table of the generated file. Every value is a string, since that is what
        the CLI takes.

        The file is the whole configuration, so a setting the file does not name
        goes back to its default on every start — this is not a place to keep
        state. The names are `mdns`, `relay`, `discovery-dns`, `dns`,
        `quic-engine`, `mesh-offload`, `tcp-congestion`, `quic-window-mib`,
        `dns-upstreams`, `on-demand`, `v4-bridge`, `interface`,
        `file-auto-accept-peers`, `inbound`, `blocked`, `download-dir`,
        `download-user`, `firewall.enabled`, `firewall.reject`,
        `firewall.default-in` and `firewall.default-out`. An unknown name is an
        error at startup, not a setting that is ignored.

        Three of those belong to the module. `interface` is the `interface`
        option (a setting that disagrees with it is refused, because the
        firewall rules are written against the option). `firewall.enabled`
        defaults to `"off"` because the NixOS firewall guards the interface
        instead of rayfish's own. `on-demand` defaults to `"off"` — the opposite
        of the daemon's own default — because a static mesh holds a connection
        to every peer and reconnects in the background, which is what lets `ray
        status` (and `services.ray-cache`) tell who is online; with on-demand
        on, a peer stays idle until traffic arrives and looks offline until
        then. Override either default here; `interface` has to match the option.
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = (pkgs.formats.toml { }).generate "rayfish.toml" (
        {
          identity_file = cfg.identityFile;
          mesh = {
            inherit (cfg.mesh) name;
            # `exit_node` only where it is true: the daemon reads an absent key
            # as false, and the file stays the signal a human reads.
            peers = lib.mapAttrsToList (
              name: peer:
              {
                inherit name;
                inherit (peer) key;
              }
              // lib.optionalAttrs peer.exitNode { exit_node = true; }
            ) cfg.mesh.peers;
          };
          settings = daemonSettings;
        }
        # The `[exit]` table only when a peer is selected: a file with no `use`
        # is direct egress, which is also what an absent section means.
        // lib.optionalAttrs (cfg.exitNode.use != null) {
          exit.use = cfg.exitNode.use;
        }
      );
      defaultText = lib.literalMD "the mesh file generated from `identityFile`, `mesh`, `exitNode` and `settings`";
      description = ''
        The declarative mesh file the daemon is started with
        (`ray daemon --config`), generated from the options above.

        Read-only: everything in it is an option, so change the option instead.
        It is exposed because it is the daemon's whole configuration and should
        be inspectable — read it to see what the daemon was actually told, or
        copy it to a node that runs `ray daemon --config` by hand.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.match hostnameLabel cfg.mesh.name != null;
        message = "services.rayfish.mesh.name: \"${cfg.mesh.name}\" is not a hostname-style label. Use 1-63 lowercase ASCII letters, digits or hyphens, not starting or ending with a hyphen: the name becomes the DNS label of <peer>.<mesh>.ray.";
      }
      {
        assertion = builtins.match interfaceName cfg.interface != null;
        message = "services.rayfish.interface: \"${cfg.interface}\" is not a usable interface name. Use 1-15 characters of ASCII letters, digits, '_', '.' or '-'.";
      }
      {
        assertion = !(cfg.settings ? interface) || cfg.settings.interface == cfg.interface;
        message = "services.rayfish.settings.interface is \"${cfg.settings.interface}\", but the mesh interface is \"${cfg.interface}\" (services.rayfish.interface), and the firewall rules are written against the option. Set services.rayfish.interface instead of the setting, or make the two agree.";
      }
      {
        assertion = exitUseValid;
        message = "services.rayfish.exitNode.use = \"${toString cfg.exitNode.use}\" names no peer in services.rayfish.mesh.peers with exitNode = true. Set exitNode = true on that peer's entry — on the gateway itself that flag is what turns it into an exit node — or name a peer that already carries it.";
      }
      {
        # The daemon needs a private key to be a node at all, and the default
        # is the host key, which only exists when something generates it.
        assertion = cfg.identityFile != defaultIdentityFile || config.services.openssh.enable;
        message = ''
          services.rayfish.identityFile is still the default, ${defaultIdentityFile}, but services.openssh is disabled, so nothing generates that host key and the daemon has no identity to run as.

          Enable services.openssh (its host key is all the mesh needs), or set services.rayfish.identityFile to the OpenSSH ed25519 private key this node should be identified by.
        '';
      }
    ]
    ++ lib.mapAttrsToList (name: _: {
      assertion = builtins.match hostnameLabel name != null;
      message = "services.rayfish.mesh.peers.\"${name}\": the attribute name is the peer's name, and \"${name}\" is not a hostname-style label. Use 1-63 lowercase ASCII letters, digits or hyphens, not starting or ending with a hyphen: the name becomes the DNS label of <peer>.<mesh>.ray.";
    }) cfg.mesh.peers;

    environment.systemPackages = [ cfg.package ];

    # Magic DNS is systemd-resolved's: the daemon registers
    # `<peer>.<mesh>.ray` with it over D-Bus each time the mesh comes up.
    services.resolved.enable = lib.mkDefault true;

    # The daemon opens /dev/net/tun itself. Without the module loaded that open
    # fails at startup, and the mesh never comes up.
    boot.kernelModules = [ "tun" ];

    # The daemon is what configures the mesh interface: it brings the TUN up and
    # assigns the address derived from this node's key. A DHCP client or
    # NetworkManager that also claimed the interface would race it — dhcpcd logs
    # "rayfish0: waiting for 3rd party to configure IP address", and
    # NetworkManager would put its own addressing and routes on a link it does
    # not own — so both are told to leave the interface alone. Each rule is
    # inert unless that daemon is enabled, so nothing changes on a host that
    # runs neither.
    networking.dhcpcd.denyInterfaces = lib.mkIf config.networking.dhcpcd.enable [ cfg.interface ];
    networking.networkmanager.unmanaged = lib.mkIf config.networking.networkmanager.enable [
      "interface-name:${cfg.interface}"
    ];

    networking.firewall = {
      # iroh's QUIC endpoint: a fixed port so that a rule can name it.
      allowedUDPPorts = lib.mkIf cfg.openFirewall [ 41383 ];

      # What the mesh may reach: this list, on the mesh interface, and nothing
      # else. `networking.firewall.interfaces` is what keeps a service published
      # to the mesh off the LAN.
      interfaces.${cfg.interface} = {
        inherit (cfg.firewall) allowedTCPPorts allowedUDPPorts;
      };

      # Or everything on the mesh interface, when the mesh is trusted as a
      # whole.
      trustedInterfaces = lib.mkIf cfg.firewall.trusted [ cfg.interface ];

      # A reply from the internet to a connection this machine made through an
      # exit peer arrives on the mesh interface, while the main routing table
      # would send it back out through the physical uplink. Strict reverse-path
      # filtering compares the two and drops the reply, so every flow through
      # the exit peer would stall after its first packet. `loose` asks only
      # that the source be routable at all — it is, it is the peer — and leaves
      # strict filtering to a host that does not route through an exit node.
      checkReversePath = lib.mkIf (cfg.exitNode.use != null) (lib.mkDefault "loose");
    };

    systemd.services.rayfish = {
      description = "rayfish mesh VPN";
      wantedBy = [ "multi-user.target" ];
      # The network has to be up (iroh binds its socket and resolves the relay),
      # and Magic DNS needs resolved and the node's host key to exist.
      after = [
        "network-online.target"
        "systemd-resolved.service"
        "sshd-keygen.service"
      ];
      wants = [
        "network-online.target"
      ]
      ++ lib.optional (
        config.services.openssh.enable && config.services.openssh.generateHostKeys
      ) "sshd-keygen.service";

      # A restart picks the new file up: the daemon reads it once, at startup.
      restartTriggers = [ cfg.configFile ];

      # `ip` for the link and the routes, `nft` for the firewall, `resolvectl`
      # for Magic DNS and `sysctl` for the forwarding knobs. The daemon runs as
      # root: the TUN device and the packet rules are root's work.
      path = [
        pkgs.iproute2
        pkgs.nftables
        pkgs.systemd
        pkgs.procps
      ];

      serviceConfig = {
        Type = "simple";
        ExecStart = "${lib.getExe cfg.package} daemon --config ${cfg.configFile}";
        # A daemon that dies can leave DNS overrides and exit-node routes
        # behind; this hook is what removes them, so it runs whatever stopped
        # the daemon (the leading `-` keeps a failure here from masking the
        # real one).
        ExecStopPost = "-${lib.getExe cfg.package} daemon --cleanup";
        Restart = "on-failure";
        RestartSec = 5;
        TimeoutStopSec = 20;
      };
    };
  };
}
