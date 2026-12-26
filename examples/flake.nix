# A standalone, commented consumer flake for a three-machine irohif fleet.
#
# It is documentation first and a template second: every option of
# `services.irohif` and `services.irohif-cache` is named below, with what it does
# and why this fleet sets it the way it does. Nothing here is specific to the
# iroh-interface repository — copy this file, replace the keys and the hardware
# blocks, and it is your fleet.
#
# The fleet, and what each machine is for:
#
#   alpha    a laptop       — roams, and sends its internet traffic out through
#                             the gateway (a client of the exit node)
#   beta     a desktop      — serves its /nix/store to the mesh, so the others
#                             substitute from it instead of the internet
#   gateway  a home server  — the exit node: it forwards the mesh's internet
#                             traffic, and offers Tor egress as well
#
# Adopting it:
#
#   1. Copy this file somewhere in your configuration repository.
#   2. Replace the three key lines under `mesh.peers` with the line from each
#      machine's `/etc/ssh/ssh_host_ed25519_key.pub` (`cat` it over ssh), and
#      rename the peers if you like — the attribute name is the name the mesh
#      and Magic DNS use.
#   3. Replace the "replace with your hardware-configuration.nix" block with
#      the real thing — one per machine: `nixos-generate-config` writes it, and
#      `nixos-rebuild` needs it to know the disk and the bootloader.
#   4. `nixos-rebuild switch --flake .#alpha` on alpha, `.#beta` on beta and
#      `.#gateway` on the gateway. Every node carries the same peer list, so a
#      node only joins once its key is in *every* copy — including its own.
#
# Read an address out of the configuration — the derived mesh address of a
# peer, without a daemon and without building anything:
#
#   nix eval --raw .#nixosConfigurations.alpha.config.services.irohif.mesh.peers.beta.address
#
# and the TOML file the daemon is started with — the path is a store path, so
# it has to be built before it can be read, since `nix eval` only prints it:
#
#   nix build --no-link --print-out-paths \
#     .#nixosConfigurations.gateway.config.services.irohif.configFile | xargs cat
#
# This file is not part of the repository's own flake, so it is loaded by path,
# with both inputs overridden so that evaluating it needs no network and writes
# no lock file:
#
#   nix eval --no-write-lock-file --raw \
#     "path:$PWD/examples#nixosConfigurations.alpha.config.system.build.toplevel.drvPath" \
#     --override-input iroh-interface "git+file://$PWD" \
#     --override-input nixpkgs "github:NixOS/nixpkgs/$(nix eval --raw \
#       --impure --expr '(builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.nixpkgs.locked.rev')"
{
  # `description`: the one line `nix flake show` and `nix flake metadata`
  # print for this flake. It is not configuration.
  description = "A three-machine irohif mesh: a laptop, a cache server and an exit node";

  # `inputs`: the two flakes this one is built from.
  inputs = {
    # `nixpkgs`: the package set and the NixOS modules every host is built
    # from. Unstable is what the irohif module is tested against.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # `iroh-interface`: the fork this fleet runs. Point it at the fork and branch you
    # actually deploy — the branch name here (`static-mesh`) is the declarative
    # one; `OWNER` is the GitHub account that hosts it. A `path:` or
    # `git+file:` URL works the same way for a local checkout.
    iroh-interface.url = "github:OWNER/iroh-interface/static-mesh";

    # `iroh-interface.inputs.nixpkgs.follows`: one nixpkgs for the host and for
    # iroh-interface's own package, instead of two copies of it in the store. Without
    # this the daemon is built against a second, independently locked nixpkgs
    # and every version-sensitive option has two answers.
    iroh-interface.inputs.nixpkgs.follows = "nixpkgs";
  };

  # `outputs`: the three NixOS configurations, each the shared `common` module
  # plus the placeholder hardware plus a small module of its own. `self` is
  # unused — this flake exports nothing else, and no other flake consumes it —
  # but it is part of the argument set every flake declares. `nixpkgs.lib` is
  # where `nixosSystem` comes from, so the host and iroh-interface's package share one
  # package set.
  outputs =
    {
      self,
      nixpkgs,
      iroh-interface,
      ...
    }:
    let
      # `system`: the platform the three hosts are built for. A fleet of one
      # architecture shares one value; a mixed fleet would move it into each
      # `nixosSystem` call (or set `nixpkgs.hostPlatform` per host instead).
      system = "x86_64-linux";

      # `mesh`: `services.irohif.mesh`, the roster, declared once.
      #
      # A static mesh has no coordinator to hand out a roster, so the peer list
      # written into the daemon's file *is* the roster, and every node carries
      # the same copy. A node is a member because its key is in this list:
      # there is no invite and no join, and a key that is missing here cannot
      # get in, however it finds the node. Two peers with the same key, or two
      # entries with the same name, are refused by the daemon.
      mesh = {
        # `mesh.name`: the network's name, a hostname-style label, the same on
        # every node. It is the DNS label in `<peer>.<mesh>.iroh`, and it is the
        # only input to the mesh's network id — two nodes that spell it
        # differently are two networks that cannot see each other, peer list or
        # not.
        name = "home";

        # `mesh.peers`: every node, keyed by the name it is known under. The
        # attribute name becomes a DNS label, so it has to be a hostname-style
        # label, and it is the name `irohif status` and `irohif-cache` use.
        #
        # Each `key` is the machine's OpenSSH ed25519 *public* key: the line in
        # `/etc/ssh/ssh_host_ed25519_key.pub`, whose trailing comment is
        # ignored. Replace the three lines below with the line from each host —
        # the keys here are real ones, from `nix/tests/keys/` of the iroh-interface
        # repository, so that this file evaluates and its addresses can be
        # read; they are nobody's machines.
        peers = {
          # `mesh.peers.<name>.key`: the peer's whole identity. Its mesh
          # address is derived from the key at evaluation time, and the daemon
          # meshes with nothing else.
          alpha.key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C alpha";

          beta.key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsv+J9Sz0JY7rPvOSJsepnSW8eT147To1llBu95lha4 beta";

          # The gateway's entry also carries the two flags that make it an
          # exit node. (The key is the third key from the iroh-interface repository's
          # test set, standing in for the home server's host key.)
          gateway = {
            key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGnUHc0aEMjJi3Gxg33q1OaoeDj7iM+nxPrhFm3It+7Z gateway";

            # `mesh.peers.gateway.exitNode`: this peer offers internet access
            # to the mesh. On the gateway itself the flag is what turns the
            # machine into one — forwarding sysctls and a NAT masquerade — and
            # on the other two it is what makes the peer selectable by
            # `exitNode.use` below. It asserts a dual-stack uplink: the offer
            # is dual-stack and nothing on a static mesh probes it.
            exitNode = true;

            # `mesh.peers.gateway.exitTor`: the same peer also offers Tor
            # egress. It needs `exitNode = true` on the same entry, and it is
            # only true of a machine that runs the Tor client itself —
            # `tor.exitEgress.enable` on the gateway, below.
            exitTor = true;
          };

          # `address` and `addressFull` are read-only and derived from `key`:
          # the RFC 5952 text form and the zero-padded form. They are not set
          # here — you read them (`...mesh.peers.beta.address`) or interpolate
          # them into a firewall rule or an ssh config entry.
        };
      };

      # Replace with your hardware-configuration.nix — one placeholder block,
      # shared by all three hosts, because it describes no real machine. On each
      # host `nixos-generate-config --show-hardware-config > hardware-<host>.nix`
      # writes the real one: split this into one module per host and import
      # that, so that the disk, the bootloader and the CPU microcode are the
      # machine's own. What is here is the least a configuration needs to
      # evaluate and build a system closure; it boots nothing.
      hardware =
        { ... }:
        {
          # No bootloader: there is no disk layout to point one at.
          boot.loader.grub.enable = false;

          # The root filesystem, as `/etc/fstab` would describe it. The device
          # never has to exist for the configuration to evaluate; it does for
          # the machine to boot.
          fileSystems."/" = {
            device = "/dev/disk/by-label/nixos";
            fsType = "ext4";
          };

          # The NixOS release the machine's state was created on. Never raise
          # this on a machine that already exists; set it once, at install
          # time.
          system.stateVersion = "25.11";
        };

      # `common`: the module every host imports — the mesh, the daemon, the
      # cache router, the firewall.
      common =
        { ... }:
        {
          # `imports`: the two modules in one import. `nixosModules.default` is
          # `services.irohif` (the daemon and its mesh interface) and
          # `services.irohif-cache` (the mesh as a substituter) together, with the
          # iroh-interface flake's build as the daemon's default package and the
          # pure-Nix address helpers already bound. Do not import
          # `nix/module.nix` by hand here, and do not import it in the host
          # modules either: `iroh-interface` is not in scope there.
          imports = [ iroh-interface.nixosModules.default ];

          # `services.openssh.enable`: the host key is the node's identity.
          # `identityFile` defaults to `/etc/ssh/ssh_host_ed25519_key`, which
          # only exists when something generates it — the module asserts this
          # and refuses to evaluate a configuration that has neither.
          services.openssh.enable = true;

          services.irohif = {
            # `enable`: run `irohif daemon --config <configFile>` as
            # `irohif.service`, bring the TUN interface and Magic DNS up, and
            # put the `irohif` CLI in `environment.systemPackages`.
            enable = true;

            # `package`: the `irohif` build the unit runs. The default is already
            # the right one — the iroh-interface flake pins its own build, for this
            # system, in `nixosModules.default` — so it is only set to take a
            # different build. `tor.transport.enable` rebuilds it with the
            # `tor` Cargo feature by itself, so the default is enough for
            # either half of the Tor support.
            #
            # package = iroh-interface.packages.${system}.irohif-tor;

            # `identityFile`: the OpenSSH ed25519 *private* key this node is
            # identified by. The default is the SSH host key, which is what the
            # peer list above lists, so it is left alone. Point it elsewhere to
            # answer under a different identity; keep that file out of the Nix
            # store, and readable only by root, which is who reads it.
            #
            # identityFile = "/etc/irohif/node-key";

            # `mesh`: the roster declared in the `let` above — the same list on
            # every host, this host's own entry included.
            inherit mesh;

            # `interface`: the TUN device the daemon creates. It is also the
            # interface the firewall rules below are written against, so the
            # default is left alone here; two meshes on one host would need two
            # names.
            #
            # interface = "iroh0";

            # `openFirewall`: open iroh's UDP port (41383) on *all*
            # interfaces, which is what lets a peer be dialled directly instead
            # of falling back to a relay. The daemon falls back to a random
            # port when 41383 is taken, and then this rule matches nothing —
            # the mesh still works, over the relay.
            openFirewall = true;

            # `mullvad.enable`: Mullvad's firewall drops every packet that does
            # not go through its tunnel, and its local network sharing covers
            # private ranges only — the mesh is `200::/7`, so peers and `.iroh`
            # names go dark while Mullvad is connected. This option marks the
            # mesh interface's traffic with the mark Mullvad lets through
            # (`0x00000f41`), and turns `networking.nftables` on to do it. Off
            # here: this fleet does not run Mullvad — set it on a machine that
            # does.
            #
            # mullvad.enable = true;

            firewall = {
              # `firewall.allowedTCPPorts`: these ports, on the mesh interface
              # and nowhere else. 22 is sshd, so `ssh alpha.home.iroh` works
              # from any node — and the same port stays closed to the LAN and
              # the internet, which is the point of publishing over the mesh.
              allowedTCPPorts = [ 22 ];

              # `firewall.allowedUDPPorts`: the same rule for a UDP service,
              # on the mesh interface only. Nothing here speaks UDP: the mesh's
              # own port is `openFirewall`'s, and it is not carried on the TUN.
              #
              # allowedUDPPorts = [ 51820 ];

              # `firewall.trusted`: trust the whole mesh interface instead of
              # naming ports — every port on this machine reachable from every
              # listed peer. Blunt, and off: the two rules above are the whole
              # surface this fleet needs.
              #
              # trusted = false;
            };

            # `settings`: node settings by the name `irohif config` gives them,
            # all strings. They are the `[settings]` table of the generated
            # file; a setting the file does not name is back to its default on
            # every start, so this is configuration, not state. An unknown name
            # fails the daemon at startup instead of being ignored.
            #
            # `interface` belongs to the option above, `firewall.enabled`
            # defaults to "off" (the NixOS firewall guards the interface; it is
            # "on" where `networking.firewall.enable` is false) and
            # `on-demand` defaults to "off" (a static mesh holds a connection
            # to every peer, which is what lets `irohif status` — and `irohif-cache`
            # — say who is online). Those three are the module's; override any
            # of them here.
            settings = {
              # `mdns`: LAN peer discovery, "on" or "off". On for a fleet whose
              # machines share a LAN now and then: it finds a peer before pkarr
              # and the relays do, which is the slow path.
              mdns = "on";

              # `dns-upstreams`: the forwarders Magic DNS sends names outside
              # the mesh to, comma-separated. Listing them explicitly keeps the
              # resolver a property of this file rather than of whatever
              # resolv.conf the machine happened to have.
              "dns-upstreams" = "9.9.9.9,1.1.1.1";
            };

            # `tor.exitEgress.enable` and `tor.transport.enable` are the two
            # Tor halves, and they belong to the machine that runs them. The
            # gateway sets the first below; the transport is discussed there
            # too, commented out.
            #
            # `configFile` is read-only and needs no setting: it is the TOML
            # file generated from everything above, the daemon's whole
            # configuration. Read it to see what the daemon was told —
            # `nix build .#nixosConfigurations.gateway.config.services.irohif.configFile`
            # prints its path.
          };

          services.irohif-cache = {
            # `enable`: run `irohif-cache`, the loopback substituter every build
            # on this machine asks first. It answers `/nix-cache-info` itself
            # and fans a narinfo lookup out to the caches of the peers the
            # daemon reports as connected, so Nix sees one cache that is either
            # up or 404 — never a peer that is offline. It also sets two Nix
            # defaults that a cache of coming and going machines needs:
            # `fallback = true` and `narinfo-cache-negative-ttl = 60`.
            enable = true;

            # `package`: the package providing `irohif-cache`. The default is
            # `services.irohif.package` — the same workspace, so the same build
            # — which is why nothing is set here.

            # `port`: the port `irohif-cache` listens on, on 127.0.0.1 only. It is
            # Nix's local substituter and never faces the mesh, so it is not
            # opened in the firewall; change it only to dodge a taken port, and
            # the substituter entry follows.
            #
            # port = 5005;

            # `priority`: the substituter priority, lower is better. 30 is
            # ahead of `https://cache.nixos.org`'s 40, so a path a peer has is
            # fetched over the mesh and only the rest leaves the house. Above
            # 40 the mesh becomes the fallback, which is the opposite of what
            # it is for.
            priority = 30;

            # `peers`: the peer names to ask, by `irohif status` name. Empty — the
            # default — asks every peer the daemon reports as connected, which
            # is what a mesh of mutually trusted machines wants. Name a subset
            # to keep a slow, metered or less trusted peer out of the lookups;
            # a listed peer that is offline is simply not asked.
            #
            # peers = [ "beta" "gateway" ];

            # `narinfoTimeout`: how long one peer's narinfo lookup may take, in
            # milliseconds. It bounds the whole exchange with that peer, so a
            # wedged cache costs this much and no more; the peers are asked
            # concurrently, so it is also the worst case for one lookup.
            #
            # narinfoTimeout = 2000;

            # `upstreamPort`: the port each peer's binary cache listens on —
            # the same on every peer, because it is how the router builds the
            # URL from a peer's mesh address. 5000 is harmonia's default and
            # `serve.port` on the machine that serves.
            #
            # upstreamPort = 5000;

            # `trustedPublicKeys`: the public halves of the peers' cache
            # signing keys, added to `nix.settings.trusted-public-keys`. Every
            # Nix checks a substituted path's signature, so without a peer's
            # key here every path from that peer is refused as unsigned and
            # rebuilt locally. This is a real key from the iroh-interface test suite;
            # replace it with the `.public` half of the key that
            # `nix-store --generate-binary-cache-key` writes on the serving
            # machine.
            trustedPublicKeys = [
              "cache.example.com-1:eIGQXcGQpc00x6/XFcyacLEUmC07u4RAEHt5Y8vdglo="
            ];
          };

          # `networking.firewall.enable`: the mesh-interface rules above are
          # `networking.firewall.interfaces.<interface>` rules, and turning
          # this firewall off turns them off with it. irohif's own firewall then
          # stays on in its place and keeps every port closed to the mesh, port
          # 22 above included, until `irohif firewall add` opens it. The module
          # warns about that.
          networking.firewall.enable = true;
        };
    in
    {
      # `nixosConfigurations`: the fleet, one system closure per machine, by the
      # name `nixos-rebuild switch --flake .#alpha` uses. All three are the same
      # three-module recipe: `common` (the mesh and the daemon), `hardware` (the
      # placeholder to replace) and one module that is this machine's alone.
      nixosConfigurations = {
        # `nixosConfigurations.alpha`: the laptop.
        #
        # Its internet traffic leaves through the gateway: `exitNode.use`
        # points the default route into the TUN, and the gateway's NAT sends
        # the answers back through the mesh. LAN traffic stays local — the
        # daemon routes the internet, not every destination — and reverse-path
        # filtering is relaxed by the module for exactly as long as an exit
        # node is selected.
        alpha = nixpkgs.lib.nixosSystem {
          # `system`: the platform this host is built for, `x86_64-linux` from
          # the `let` above.
          inherit system;
          modules = [
            common
            hardware
            (
              { ... }:
              {
                # `networking.hostName`: not an irohif option — the mesh knows
                # this machine by its peer name — but each host needs its own
                # name for the prompt and the journal.
                networking.hostName = "alpha";

                services.irohif = {
                  # `exitNode.use`: the peer this machine's internet traffic
                  # leaves through, by peer name. It has to carry
                  # `exitNode = true`, and it cannot be this node.
                  exitNode.use = "gateway";

                  # `exitNode.tor`: leave through that peer's Tor client
                  # instead of its uplink — IPv4 TCP and DNS only, everything
                  # else refused, IPv6 included. It is commented out because it
                  # is a per-machine choice: it is slower and carries less than
                  # the gateway's own uplink, and the point of Tor is that the
                  # traffic reaches the internet from a Tor exit relay rather
                  # than from the gateway's address. It needs `exitNode.use`
                  # and `exitTor = true` on the gateway's entry.
                  #
                  # exitNode.tor = true;
                };
              }
            )
          ];
        };

        # `nixosConfigurations.beta`: the desktop, which serves its store.
        beta = nixpkgs.lib.nixosSystem {
          # `system`: the same platform as the other two.
          inherit system;
          modules = [
            common
            hardware
            (
              { ... }:
              {
                # `networking.hostName`: this machine's own name, as on alpha.
                networking.hostName = "beta";

                services.irohif-cache = {
                  # `serve`: this machine's `/nix/store`, published to the
                  # mesh with harmonia, so the other nodes are clients of this
                  # cache. The cache is reachable at this machine's mesh
                  # address on `serve.port` and nowhere else.
                  serve = {
                    # `serve.enable`: run harmonia over this store.
                    enable = true;

                    # `serve.port`: the port the peers' routers reach this
                    # cache at. Left at the default, which they build from a
                    # mesh address and their own `upstreamPort`. Change it and
                    # every peer needs the same `upstreamPort`.
                    #
                    # port = 5000;

                    # `serve.signKeyPaths`: the secret halves of the keys
                    # harmonia signs this cache's narinfos with. Required when
                    # `serve.enable` is on: an unsigned narinfo is refused by
                    # every peer and rebuilt there. The matching public half is
                    # what the peers list in `trustedPublicKeys` above. Keep
                    # the file off the store and root-only — harmonia reads it
                    # as a systemd credential.
                    signKeyPaths = [ "/var/lib/secrets/cache-key" ];

                    # `serve.openFirewall`: open `serve.port` on the mesh
                    # interface, and only there. harmonia binds `[::]`, so this
                    # rule is what keeps the cache off the LAN and the
                    # internet; without it the peers cannot reach it at all.
                    openFirewall = true;
                  };
                };
              }
            )
          ];
        };

        # `nixosConfigurations.gateway`: the home server, the exit node.
        #
        # Its `mesh.peers` entry says `exitNode = true` and `exitTor = true`,
        # which is the offer; the module reads the flags to enable forwarding
        # and NAT. This configuration adds the other half of the Tor offer: the
        # Tor client the peers' redirected traffic arrives at.
        gateway = nixpkgs.lib.nixosSystem {
          # `system`: the same platform as the other two.
          inherit system;
          modules = [
            common
            hardware
            (
              { ... }:
              {
                # `networking.hostName`: this machine's own name, as on alpha.
                networking.hostName = "gateway";

                services.irohif = {
                  # `tor.exitEgress.enable`: run `services.tor` as a client
                  # with its TransPort on 127.0.0.1:9040 and its DNSPort on
                  # 127.0.0.1:9053, and open those two ports on the mesh
                  # interface, where the daemon's DNAT delivers a client's
                  # packets. Both stay on loopback otherwise, so neither the
                  # LAN nor the internet can use this machine as a proxy.
                  tor.exitEgress.enable = true;

                  # `tor.transport.enable`: carry the mesh's own connections
                  # over onion services derived from the peers' keys, dialled
                  # through this machine's local Tor daemon. A node then needs
                  # no reachable address at all and works behind any NAT — at
                  # the cost of Tor latency; a direct path is still preferred
                  # when one is available. It is per node, and both ends of a
                  # connection need it for that connection to go through Tor.
                  # The module enables `services.tor` as a client, adds a
                  # ControlPort on 127.0.0.1:9051 with cookie authentication,
                  # and rebuilds the package with the `tor` Cargo feature,
                  # which the ordinary build does not have.
                  #
                  # tor.transport.enable = true;
                };

                # No `exitNode.use` here: a gateway is not its own client. It
                # also keeps its own internet traffic on its own uplink, which
                # is what the forwarding above sends the mesh's traffic to.
              }
            )
          ];
        };
      };
    };

  # Future: irohif-cache
  #
  # The router asks every connected peer at once and takes the first answer,
  # so there is no load spreading: the same fast peer serves every path it has
  # while the others are asked anyway. Per-peer priority does not exist either
  # — every listed peer is equal, and `services.irohif-cache.peers` only decides
  # who is asked, not who wins.
  #
  # Both want a policy that is not implemented yet: prefer the fastest
  # responder, or the least loaded one, or weight peers per machine (a desktop
  # with a fast disk before a laptop on wifi), expressed as an option here
  # rather than as a shorter `peers` list. Until then, `peers` is the only
  # lever, and it is a blunt one.
}
