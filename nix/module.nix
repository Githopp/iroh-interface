# `services.irohif`: the daemon, with the mesh declared in NixOS.
#
# The module writes one file — `services.irohif.configFile` — and runs
# `irohif daemon --config <file>` on it. That file is the daemon's whole
# configuration: the node identity, the mesh name, the peer list with each
# peer's exit-node and Tor-egress flags, the transport, the exit selection and
# the node settings. Everything around it is NixOS configuration: the firewall
# rules, the systemd unit, the TUN module, and Magic DNS over systemd-resolved.
#
# The peer list is written once and copied to every node. A static mesh has no
# coordinator, so each node's roster is that same list and each node appears in
# it under the name the other nodes use for it. The keys are OpenSSH ed25519
# public keys — the line in a node's `/etc/ssh/ssh_host_ed25519_key.pub` — and a
# peer's mesh address is derived from its key. That derivation is why the module
# takes the flake's pure-Nix helpers (`nix/lib.nix`) as `irohifLib`:
# `mesh.peers.<name>.address` is an address that a firewall rule or an ssh
# config entry in the same configuration can interpolate, without a daemon to
# ask and without building anything.
#
# `nixosModules.default` of the iroh-interface flake already passes both arguments and
# pins this flake's binary as the default package. Importing the file directly
# is for an embedder that supplies its own:
#
#   imports = [ (import ./nix/module.nix { irohifLib = ...; }) ];
#
# The same file also declares the two Tor halves of the mesh — `tor.transport`
# carries the mesh's own connections over onion services, `tor.exitEgress` makes
# an exit node hand its Tor clients' traffic to the local Tor daemon — because
# both need NixOS configuration beyond the daemon's file: a Tor daemon, the
# ControlPort or the loopback TransPort/DNSPort it listens on, and firewall rules
# for the ports the daemon's redirect reaches on the mesh interface.
{
  irohifLib,
  defaultPackage ? null,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.irohif;

  # A hostname-style label: what the daemon accepts for a mesh or a peer name
  # (`hostname::is_valid_hostname`) and what Magic DNS can put in front of
  # `.iroh`. One leading and one trailing alphanumeric keep a hyphen out of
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
  # `"firewall.enabled"` is off while something else decides what the mesh may
  # reach: the NixOS firewall, which guards the interface with the rules below,
  # so irohif's own is redundant, or `firewall.trusted`, which opens all of it on
  # purpose. With neither, nothing would stand between the peers and the ports of
  # this machine, so irohif's own stays on: it drops inbound TCP and UDP and lets
  # ping through.
  #
  # `"on-demand"` is off, the opposite of the daemon's own default, because a
  # static mesh keeps a connection to every peer in its list — and reconnects in
  # the background when one drops — rather than dialling a peer only once
  # traffic arrives. That is what makes `irohif status` able to say who is online
  # right now, and it is what `irohif-cache` reads to know which peers' binary
  # caches to ask: with on-demand on, every peer would look idle until something
  # sent it a packet, so a substituter would find no cache to ask, and the first
  # packet to a sleeping peer would pay for the dial.
  daemonSettings = {
    "firewall.enabled" =
      if config.networking.firewall.enable || cfg.firewall.trusted then "off" else "on";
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

  # `exitNode.tor` sends that traffic to the named peer's Tor client, so the
  # peer has to offer one: `exit_tor = true` on its entry. Checked here for the
  # same reason — the daemon would refuse the file at the next start. A `null`
  # selection is left to its own assertion, which says the more useful thing.
  exitTorValid =
    !cfg.exitNode.tor
    || cfg.exitNode.use == null
    || (builtins.hasAttr cfg.exitNode.use cfg.mesh.peers && cfg.mesh.peers.${cfg.exitNode.use}.exitTor);

  # The loopback ports Tor serves the mesh's egress on: the TransPort the
  # daemon's nftables rules re-target a Tor client's IPv4 TCP to, and the
  # DNSPort they send its DNS to. They are Tor's own defaults for
  # `client.transparentProxy` and `client.dns` in this nixpkgs, checked against
  # `nixos/modules/services/security/tor.nix`; they are named here because the
  # firewall has to open them on the mesh interface, and because the daemon is
  # built with the same two numbers.
  torTransPort = 9040;
  torDNSPort = 9053;

  # Whether this node runs a Tor daemon at all: as the client that serves Tor
  # egress to the mesh, or as the transport that carries the mesh's own
  # connections over onion services. Either way the daemon has to be started
  # first, and either way one client half is all it takes.
  torEnabled = cfg.tor.exitEgress.enable || cfg.tor.transport.enable;

  # Whether this configuration opens ports to the mesh that stay closed all the
  # same. The two port lists are `networking.firewall` rules, so with that
  # firewall off they do nothing, and irohif's own firewall drops what arrives
  # for them; the warning below says so. A configuration that turns irohif's
  # firewall off too, in any spelling the daemon takes (`parse_bool` in
  # `src/config/settings.rs`), filters the interface itself or not at all, and
  # needs no warning. `services.irohif-cache` publishes its cache by setting
  # `firewall.allowedTCPPorts`, so a cache served to the mesh is one of these
  # too, with no separate check.
  portsStayClosed =
    !config.networking.firewall.enable
    && !(lib.elem (lib.toLower daemonSettings."firewall.enabled") [
      "off"
      "false"
      "no"
      "0"
    ])
    && (cfg.firewall.allowedTCPPorts != [ ] || cfg.firewall.allowedUDPPorts != [ ]);

  # The build the unit runs. A mesh carried over Tor needs the `tor` Cargo
  # feature, which the ordinary build does not have, so the package is rebuilt
  # through `override` — that is what a package built by `callPackage` is for.
  # A package that cannot be overridden is taken as given, and the assertion
  # below asks that whoever supplied it built the feature in.
  irohifPackage =
    if cfg.tor.transport.enable && cfg.package ? override then
      cfg.package.override { withTor = true; }
    else
      cfg.package;
in
{
  options.services.irohif = {
    enable = lib.mkEnableOption "irohif, a peer-to-peer mesh VPN whose peers are declared in this configuration";

    package = lib.mkOption {
      type = lib.types.package;
      default = if defaultPackage != null then defaultPackage else pkgs.irohif;
      defaultText =
        if defaultPackage == null then
          lib.literalExpression "pkgs.irohif"
        else
          lib.literalMD "the package the importer passed as `defaultPackage`";
      description = ''
        The `irohif` package: the daemon the unit runs, and the CLI that
        `environment.systemPackages` puts on the machine.

        With `tor.transport.enable` the module runs `package.override { withTor
        = true; }` — the same version built with the `tor` Cargo feature — so
        the default is enough for either half of the Tor support. A package that
        offers no `override` is run as it was given, and has to carry the
        feature itself.
      '';
    };

    identityFile = lib.mkOption {
      type = lib.types.str;
      default = defaultIdentityFile;
      example = "/etc/irohif/node-key";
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

        It names two things. Magic DNS puts a peer at `<peer>.<mesh>.iroh`, so
        this is the label before `.iroh` — the part an operator types. The mesh's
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
                  (the nftables table `irohif_exit`, and the forwarding
                  sysctls), and lets every peer in the file use it. On the other
                  nodes the same flag is what makes the peer *selectable* — by
                  `exitNode.use` here, or by `irohif exit-node use <mesh> <peer>`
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

              exitTor = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = ''
                  This exit node also offers Tor egress.

                  The machine this entry names runs a Tor client with a TransPort
                  and a DNSPort — `tor.exitEgress.enable` on that machine, which
                  is what configures it — and a peer that selects it with
                  `exitNode.tor`, or with `irohif exit-node use <mesh> <peer>
                  --tor`, has its IPv4 TCP and its DNS handed to that client
                  instead of leaving through this node's own uplink. Everything
                  else is refused, every IPv6 packet included: only what Tor can
                  carry goes out, and nothing goes out beside it.

                  Only meaningful on a peer that also carries `exitNode = true`,
                  since a Tor client is a way out through an exit node; the
                  daemon refuses the file when this flag stands alone.
                '';
              };

              address = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = irohifLib.meshAddress config.key;
                defaultText = lib.literalMD "the mesh address derived from `key`";
                description = ''
                  `${name}`'s mesh address in the RFC 5952 text form `irohif addr`
                  prints, derived from `key` at evaluation time.

                  It is what the mesh actually routes to, so it can be used in
                  the same configuration: a firewall rule, an ssh config entry,
                  a `ping6`.
                '';
              };

              addressFull = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = irohifLib.meshAddressFull config.key;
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

        The attribute name becomes a DNS label (`<peer>.<mesh>.iroh`), so it has
        to be a hostname-style label, and a node's name is how the rest of the
        mesh addresses it and the name a firewall rule suggests.

        A peer's `exitNode` says whether it offers internet access: it is what
        makes that node a gateway and what lets `services.irohif.exitNode.use`
        name it. Its `exitTor` adds Tor egress to that offer, which is what
        `services.irohif.exitNode.tor` selects.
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
        with `irohif exit-node use <mesh> <peer>` to switch the gateway, or
        `irohif exit-node none <mesh>` for direct internet again, each followed by
        `irohif up`. The file wins on the next start: the configured peer comes
        back.
      '';
    };

    exitNode.tor = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Leave through the selected peer's Tor client rather than through its
        uplink.

        The daemon redirects this machine's IPv4 TCP to that peer's TransPort
        and its DNS to its DNSPort, and refuses everything else — every IPv6
        packet included. What leaves the mesh is what Tor carries: TCP, and the
        names it resolves. It is slower than the same peer's uplink and carries
        less, but the traffic leaves through the Tor network rather than from
        the gateway's own address, and what Tor cannot carry is refused instead
        of leaking past it.

        Needs `exitNode.use`: Tor egress is a way through an exit node. The peer
        it names has to carry `mesh.peers.<name>.exitTor = true`, since only a
        machine that runs the Tor client can serve it.

        Like `exitNode.use` this is the choice the daemon starts with;
        `irohif exit-node use <mesh> <peer> --tor` followed by `irohif up` switches it
        at runtime, and `irohif exit-node use <mesh> <peer>` switches Tor back off
        without changing the gateway.
      '';
    };

    interface = lib.mkOption {
      type = lib.types.str;
      default = "iroh0";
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

        The list needs `networking.firewall.enable`. With that firewall off, the
        module warns, and the ports stay closed until `irohif firewall add` opens
        them.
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
        Node settings, by the name `irohif config` gives them: the `[settings]`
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
        instead of irohif's own — and to `"on"` when `networking.firewall.enable`
        is false, so that the mesh is never left without a firewall unasked. Set
        it to `"off"` there if you filter the interface with rules of your own.
        `on-demand` defaults to `"off"` — the opposite
        of the daemon's own default — because a static mesh holds a connection
        to every peer and reconnects in the background, which is what lets `irohif
        status` (and `services.irohif-cache`) tell who is online; with on-demand
        on, a peer stays idle until traffic arrives and looks offline until
        then. Override either default here; `interface` has to match the option.
      '';
    };

    mullvad.enable = lib.mkEnableOption ''
      a bypass through Mullvad's firewall for the mesh's own traffic

      Mullvad's firewall drops every packet that does not go through its
      tunnel. Its local network sharing is the exception, and it allows private
      ranges only — the mesh is `200::/7`, which is neither private nor
      Mullvad's — so with Mullvad connected the peers are unreachable and their
      `<peer>.<mesh>.iroh` names resolve to an address nothing answers on.

      Mullvad lets a connection through when the connection's conntrack mark is
      `0x00000f41`: the value its own split tunnelling sets to say that a
      connection may leave beside the tunnel, as `mullvad-exclude` does.
      Enabling this marks the mesh's traffic with that value.
      `networking.nftables.enable` is turned on, and the table
      `irohif-mullvad` (family `inet`) sets the mark on the output hook for
      what goes into `<interface>` and on the input hook for what arrives from
      it — traffic inside the mesh, either direction.

      Only that traffic is marked. The daemon's encrypted UDP still leaves
      through the physical uplink, where Mullvad's rules see it and carry it
      through the tunnel like anything else. Internet traffic routed through an
      irohif exit node (`exitNode.use`) goes the other way: it enters the mesh
      interface, is marked along with everything else on it, and leaves through
      the exit node instead of through Mullvad — it bypasses Mullvad, which is
      what makes an exit node usable at all while Mullvad is connected.
    '';

    tor.exitEgress.enable = lib.mkEnableOption ''
      Tor egress for the peers that ask this exit node for it: the local Tor
      client the daemon redirects their traffic to

      Set it on the machine whose own peer entry carries `exitTor = true` — the
      exit node that offers Tor egress. It turns `services.tor` on as a client
      with a TransPort on 127.0.0.1:9040 and a DNSPort on 127.0.0.1:9053, and
      opens those two ports on the mesh interface, where the redirected packets
      arrive. Both stay on loopback, so neither the LAN nor the internet can
      reach the Tor daemon through them; only the daemon's redirect puts a
      packet there.
    '';

    tor.transport.enable = lib.mkEnableOption ''
      the Tor mesh transport, which also reaches peers through onion services
      derived from their keys

      A node then needs no reachable address at all: it publishes an onion
      service derived from its key and dials the others' through the local Tor
      daemon, so the mesh works behind any NAT. Slower than a direct connection,
      which the daemon still prefers when it can get one. The daemon drives Tor
      over the local ControlPort on 127.0.0.1:9051, authenticated by Tor's
      cookie file: it runs as root, which is what lets it read the cookie. The
      module enables `services.tor` and rebuilds `package` with the `tor` Cargo
      feature, since the ordinary build has no Tor transport.
    '';

    configFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = (pkgs.formats.toml { }).generate "irohif.toml" (
        {
          identity_file = cfg.identityFile;
          mesh = {
            inherit (cfg.mesh) name;
            # `exit_node` and `exit_tor` only where they are true: the daemon
            # reads an absent key as false, and the file stays the signal a
            # human reads.
            peers = lib.mapAttrsToList (
              name: peer:
              {
                inherit name;
                inherit (peer) key;
              }
              // lib.optionalAttrs peer.exitNode { exit_node = true; }
              // lib.optionalAttrs peer.exitTor { exit_tor = true; }
            ) cfg.mesh.peers;
          }
          # `[mesh] transport`: how peers reach each other. An absent key is
          # the direct connection; `"tor"` is onion services through the local
          # Tor daemon.
          // lib.optionalAttrs cfg.tor.transport.enable { transport = "tor"; };
          settings = daemonSettings;
        }
        # The `[exit]` table only when a peer is selected: a file with no `use`
        # is direct egress, which is also what an absent section means. `tor`
        # is the same rule inside it: absent is that gateway's own uplink.
        // lib.optionalAttrs (cfg.exitNode.use != null) {
          exit = {
            use = cfg.exitNode.use;
          }
          // lib.optionalAttrs cfg.exitNode.tor { tor = true; };
        }
      );
      defaultText = lib.literalMD "the mesh file generated from `identityFile`, `mesh`, `exitNode`, `settings` and `tor`";
      description = ''
        The declarative mesh file the daemon is started with
        (`irohif daemon --config`), generated from the options above.

        Read-only: everything in it is an option, so change the option instead.
        It is exposed because it is the daemon's whole configuration and should
        be inspectable — read it to see what the daemon was actually told, or
        copy it to a node that runs `irohif daemon --config` by hand.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.match hostnameLabel cfg.mesh.name != null;
        message = "services.irohif.mesh.name: \"${cfg.mesh.name}\" is not a hostname-style label. Use 1-63 lowercase ASCII letters, digits or hyphens, not starting or ending with a hyphen: the name becomes the DNS label of <peer>.<mesh>.iroh.";
      }
      {
        assertion = builtins.match interfaceName cfg.interface != null;
        message = "services.irohif.interface: \"${cfg.interface}\" is not a usable interface name. Use 1-15 characters of ASCII letters, digits, '_', '.' or '-'.";
      }
      {
        assertion = !(cfg.settings ? interface) || cfg.settings.interface == cfg.interface;
        message = "services.irohif.settings.interface is \"${cfg.settings.interface}\", but the mesh interface is \"${cfg.interface}\" (services.irohif.interface), and the firewall rules are written against the option. Set services.irohif.interface instead of the setting, or make the two agree.";
      }
      {
        assertion = exitUseValid;
        message = "services.irohif.exitNode.use = \"${toString cfg.exitNode.use}\" names no peer in services.irohif.mesh.peers with exitNode = true. Set exitNode = true on that peer's entry — on the gateway itself that flag is what turns it into an exit node — or name a peer that already carries it.";
      }
      {
        assertion = !cfg.exitNode.tor || cfg.exitNode.use != null;
        message = "services.irohif.exitNode.tor = true, but services.irohif.exitNode.use is null. Tor egress leaves through an exit node, so name the gateway in services.irohif.exitNode.use — or leave tor off and route directly.";
      }
      {
        assertion = exitTorValid;
        message = "services.irohif.exitNode.tor = true, but the peer services.irohif.exitNode.use names (\"${toString cfg.exitNode.use}\") does not carry mesh.peers.\"${toString cfg.exitNode.use}\".exitTor = true. Only an exit node whose entry offers Tor egress — set exitTor = true on that entry, on every node's copy of the list, plus tor.exitEgress.enable on the gateway itself — runs the Tor client this would route through.";
      }
      {
        # A custom package that no one can `override` is used as it was handed
        # over, so nothing turns the feature on; the build has to have it.
        assertion =
          !cfg.tor.transport.enable || cfg.package ? override || (cfg.package.passthru.withTor or false);
        message = "services.irohif.tor.transport.enable = true, but services.irohif.package is a package without an `override`, so the module cannot rebuild it with the `tor` Cargo feature, and the build it was given does not record carrying it (`passthru.withTor`). Build the package with `withTor = true` — `packages.irohif-tor` of the iroh-interface flake is that build — or leave tor.transport off.";
      }
      {
        # The daemon needs a private key to be a node at all, and the default
        # is the host key, which only exists when something generates it.
        assertion = cfg.identityFile != defaultIdentityFile || config.services.openssh.enable;
        message = ''
          services.irohif.identityFile is still the default, ${defaultIdentityFile}, but services.openssh is disabled, so nothing generates that host key and the daemon has no identity to run as.

          Enable services.openssh (its host key is all the mesh needs), or set services.irohif.identityFile to the OpenSSH ed25519 private key this node should be identified by.
        '';
      }
    ]
    ++ lib.mapAttrsToList (name: _: {
      assertion = builtins.match hostnameLabel name != null;
      message = "services.irohif.mesh.peers.\"${name}\": the attribute name is the peer's name, and \"${name}\" is not a hostname-style label. Use 1-63 lowercase ASCII letters, digits or hyphens, not starting or ending with a hyphen: the name becomes the DNS label of <peer>.<mesh>.iroh.";
    }) cfg.mesh.peers
    ++ lib.mapAttrsToList (name: peer: {
      assertion = !peer.exitTor || peer.exitNode;
      message = "services.irohif.mesh.peers.\"${name}\".exitTor = true needs exitNode = true on the same entry. A peer offers Tor egress as an exit node: the machine that already forwards the mesh's internet traffic is the one that runs the Tor client that traffic is redirected to.";
    }) cfg.mesh.peers;

    # Two configurations that work until a packet has to cross a firewall, and
    # that nothing else would report.
    warnings =
      # The port lists are `networking.firewall` rules. With that firewall off,
      # irohif's own is on instead, and it does not know the lists.
      lib.optional portsStayClosed ''
        services.irohif.firewall.allowedTCPPorts or allowedUDPPorts is set, but networking.firewall.enable is false, so those ports stay closed to the mesh: they are rules of the NixOS firewall, and irohif's own firewall, which is on instead, does not know them. Either enable networking.firewall; or open each port once on this machine with `irohif firewall add in allow --proto tcp --port <port>`, which the daemon keeps across restarts; or, if you filter ${cfg.interface} with rules of your own, set services.irohif.settings."firewall.enabled" = "off".
      ''
      # Mullvad's firewall is not the NixOS one: it drops what it does not
      # route into its tunnel, and `mullvad.enable` is the option that lets the
      # mesh past it.
      ++ lib.optional (config.services.mullvad-vpn.enable && !cfg.mullvad.enable) ''
        services.mullvad-vpn.enable is true and services.irohif.mullvad.enable is false, so Mullvad's firewall will block the mesh while it is connected: it drops every packet that does not go through its tunnel, and its local network sharing allows private ranges only while the mesh is 200::/7, so mesh peers and their .iroh names are unreachable. Set services.irohif.mullvad.enable = true to mark the mesh's traffic with the mark Mullvad lets through.
      '';

    environment.systemPackages = [ irohifPackage ];

    # Magic DNS is systemd-resolved's: the daemon registers
    # `<peer>.<mesh>.iroh` with it over D-Bus each time the mesh comes up.
    services.resolved.enable = lib.mkDefault true;

    # The daemon opens /dev/net/tun itself. Without the module loaded that open
    # fails at startup, and the mesh never comes up.
    boot.kernelModules = [ "tun" ];

    # The daemon is what configures the mesh interface: it brings the TUN up and
    # assigns the address derived from this node's key. A DHCP client or
    # NetworkManager that also claimed the interface would race it — dhcpcd logs
    # "iroh0: waiting for 3rd party to configure IP address", and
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
      #
      # The two Tor ports an exit node serving Tor egress needs are on this
      # interface for the same reason. A Tor client's packets reach the
      # TransPort and the DNSPort only after the daemon has DNAT'd them to
      # 127.0.0.1 — and a DNAT'd packet is still an input packet on the
      # interface it arrived on, `iroh0`, which is the interface the filter
      # chain sees. (The redirect itself is why the daemon sets
      # `route_localnet` on the interface: without it the kernel drops a packet
      # re-targeted at the loopback range as a martian.) Opening the ports on
      # `lo` would match nothing, and opening them on every interface would put
      # a Tor proxy in front of the LAN and the internet.
      interfaces.${cfg.interface} = {
        allowedTCPPorts =
          cfg.firewall.allowedTCPPorts ++ lib.optional cfg.tor.exitEgress.enable torTransPort;
        allowedUDPPorts = cfg.firewall.allowedUDPPorts ++ lib.optional cfg.tor.exitEgress.enable torDNSPort;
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

    # The way past Mullvad's firewall is a conntrack mark, and a mark is set by
    # the kernel's packet filter, not by the daemon: the daemon's own firewall
    # is off here, and it is a userspace filter either way. So the bypass is a
    # table of its own.
    #
    # The two chains mark the same flows from their two ends — `output` what
    # this machine sends into the mesh, `input` what arrives from it. Both sit
    # at priority -100, ahead of the priority 0 where the ordinary filtering
    # hooks run, so the mark is there before any rule decides on the packet.
    #
    # A table is inert unless `networking.nftables.enable`, and that option is
    # also what chooses the backend of `networking.firewall`: turning it on
    # moves the NixOS firewall to nftables as well, which is the backend the
    # mark belongs to in any case.
    networking.nftables = lib.mkIf cfg.mullvad.enable {
      enable = true;
      tables.irohif-mullvad = {
        family = "inet";
        content = ''
          chain output {
            type filter hook output priority -100; policy accept;
            oifname "${cfg.interface}" ct mark set 0x00000f41
          }
          chain input {
            type filter hook input priority -100; policy accept;
            iifname "${cfg.interface}" ct mark set 0x00000f41
          }
        '';
      };
    };

    # The Tor daemon behind both halves: a client either way, since neither
    # serving egress nor dialling onion services needs a relay.
    services.tor.enable = lib.mkIf torEnabled true;
    services.tor.client.enable = lib.mkIf torEnabled true;

    # Tor egress: the two loopback ports the daemon's DNAT sends a Tor client's
    # traffic to — IPv4 TCP to the TransPort, DNS to the DNSPort. These NixOS
    # options default to exactly 127.0.0.1:9040 and 127.0.0.1:9053 in the pinned
    # nixpkgs, which is what the constants above and the daemon's own build
    # assume; setting them by hand as well would only let the two disagree.
    services.tor.client.transparentProxy.enable = lib.mkIf cfg.tor.exitEgress.enable true;
    services.tor.client.dns.enable = lib.mkIf cfg.tor.exitEgress.enable true;

    # The transport drives Tor over its ControlPort, and the cookie file under
    # Tor's data directory is the credential: the daemon runs as root, so it can
    # read it, and the port stays on loopback.
    services.tor.settings = lib.mkIf cfg.tor.transport.enable {
      ControlPort = [
        {
          port = 9051;
        }
      ];
      CookieAuthentication = true;
    };

    systemd.services.irohif = {
      description = "irohif mesh VPN";
      wantedBy = [ "multi-user.target" ];
      # The network has to be up (iroh binds its socket and resolves the relay),
      # and Magic DNS needs resolved and the node's host key to exist. Tor joins
      # them when either half uses it: the daemon dials its ControlPort, or
      # hands it the packets a Tor client sends, and neither port is listening
      # until tor.service is up.
      after = [
        "network-online.target"
        "systemd-resolved.service"
        "sshd-keygen.service"
      ]
      ++ lib.optional torEnabled "tor.service";
      wants = [
        "network-online.target"
      ]
      ++ lib.optional (
        config.services.openssh.enable && config.services.openssh.generateHostKeys
      ) "sshd-keygen.service"
      ++ lib.optional torEnabled "tor.service";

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
        ExecStart = "${lib.getExe irohifPackage} daemon --config ${cfg.configFile}";
        # A daemon that dies can leave DNS overrides and exit-node routes
        # behind; this hook is what removes them, so it runs whatever stopped
        # the daemon (the leading `-` keeps a failure here from masking the
        # real one).
        ExecStopPost = "-${lib.getExe irohifPackage} daemon --cleanup";
        Restart = "on-failure";
        RestartSec = 5;
        TimeoutStopSec = 20;
      };
    };
  };
}
