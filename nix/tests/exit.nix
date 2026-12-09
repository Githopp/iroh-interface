# A three-node VM test of the declarative exit node.
#
# alpha and beta are one mesh, with the same peer list on both: alpha's entry
# says it offers an exit node, so alpha is a gateway, and beta — which selects it
# in `[exit] use` — sends its internet traffic through it. The third machine is
# the internet, and nothing on it belongs to the mesh.
#
# The topology is a router's, not a flat wire, or the test would prove nothing.
# alpha reaches the internet over a second VLAN, where it holds 11.0.0.1/24, and
# 12.0.0.0/8 lies *behind* a router at 11.0.0.2 rather than on that link, so a
# packet to 12.0.0.1 only arrives if alpha forwards it and masquerades it. beta
# has no route into that network at all: the mesh is its only way there. That is
# what makes the two runtime steps mean something — with the gateway taken away
# the same request has nowhere to go, and with it back the request works again.
#
# The internet host reports whom it saw. Its server answers every GET with the
# source address of the connection, so a request that arrived through alpha reads
# 11.0.0.1 — alpha's uplink — and never beta's address. That is what makes this
# a test of NAT and not only of routing.
#
# What the test also pins is the module's shape rather than the daemon's
# behaviour: `mesh.peers.<name>.exitNode` is an `exit_node = true` in the
# generated file, `exitNode.use` is an `[exit]` section in it, and the choice is
# a `ray exit-node use` away from being changed at runtime.
#
# The keys under `keys/` are the throwaway test vectors `mesh.nix` uses, so the
# node identities are the same ones; this test uses alpha and beta.
{
  pkgs,
  lib,
  meshLib,
  rayfishModule,
}:
let
  # The mesh's nodes, in the peer list of both. The internet host is not one.
  nodeNames = [
    "alpha"
    "beta"
  ];

  # A node's public key line without the newline the file ends with.
  keyOf = node: lib.removeSuffix "\n" (builtins.readFile (./keys + "/${node}.pub"));

  # The address the daemon will use for alpha, derived at evaluation time in
  # Nix, the same way `mesh.peers.<name>.address` is.
  alphaAddress = meshLib.meshAddress (keyOf "alpha");

  # The address beta asks for. It lives on the internet host's loopback, one hop
  # past the router, so it is never on-link for the gateway.
  internetAddress = "12.0.0.1";
  # The address the internet host must see a request come from: alpha's address
  # on the uplink VLAN, which is what the gateway masquerades to.
  gatewayAddress = "11.0.0.1";
  # The router between alpha's uplink and the internet network.
  routerAddress = "11.0.0.2";

  # The internet host's server: every GET is answered with the address the
  # connection came from, so the script can tell who the far side really saw.
  httpServer = pkgs.writeText "exit-http.py" ''
    import http.server
    import socket


    class DualStack(http.server.ThreadingHTTPServer):
        """[::]:8080, taking IPv4 connections on the same socket.

        The gateway forwards IPv4 packets, so a request arrives as
        ::ffff:11.0.0.1; `IPV6_V6ONLY` off is what lets one socket take both
        families.
        """

        address_family = socket.AF_INET6

        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()


    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            peer = self.client_address[0]
            if peer.startswith("::ffff:"):
                peer = peer[len("::ffff:"):]
            body = (peer + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass


    DualStack(("::", 8080), Handler).serve_forever()
  '';

  # A node of the test mesh: the module under test, its own key as the node
  # identity, the peers it knows about, and which of them offer an exit node.
  # Both nodes declare the same list; only beta selects one.
  meshNode =
    { key, exitNodes }:
    {
      imports = [ rayfishModule ];

      services.rayfish = {
        enable = true;
        identityFile = "/etc/rayfish-test/key";
        mesh = {
          name = "home";
          peers = lib.genAttrs nodeNames (peer: {
            key = keyOf peer;
            exitNode = lib.elem peer exitNodes;
          });
        };

        # The direct connection between two VMs needs iroh's UDP port open on
        # the test VLAN: without it the peers would fall back to the public
        # relay, and a test builds in a sandbox with no way to reach it.
        openFirewall = true;
      };

      # mDNS is multicast straight onto the VLAN, and it is how the two find
      # each other before the mesh exists — so their own firewalls have to let
      # it in. This is the harness's requirement, not the module's.
      networking.firewall.allowedUDPPorts = [ 5353 ];

      # Each VM has more than one NIC: eth0 is QEMU's user-mode network, eth1 is
      # the mesh's test VLAN. iroh's mDNS sends its multicast query to
      # 224.0.0.251 by route lookup, so without this route it leaves through
      # eth0, where no other VM can hear it, and the peers never find each
      # other. On a real host the default route and the LAN are the same
      # interface, so this route is a fact of the test harness, not of a
      # deployment.
      networking.interfaces.eth1.ipv4.routes = [
        {
          address = "224.0.0.0";
          prefixLength = 4;
        }
      ];

      # The node identity, readable by root and nothing else.
      environment.etc."rayfish-test/key" = {
        source = key;
        mode = "0400";
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "rayfish-exit";

  nodes = {
    # The gateway and the router are the same machine as far as the addresses
    # go: alpha holds the uplink address, 12.0.0.0/8 is one hop further on.
    alpha = lib.mkMerge [
      (meshNode {
        key = ./keys/alpha;
        exitNodes = [ "alpha" ];
      })

      {
        # Two VLANs: the mesh's (vlan 1, which is eth1) and the uplink (vlan 2,
        # eth2 — a VLAN's interface number follows its place in this list).
        virtualisation.vlans = [
          1
          2
        ];

        networking.interfaces.eth2.ipv4.addresses = [
          {
            address = gatewayAddress;
            prefixLength = 24;
          }
        ];

        # The internet network is not on this link: it sits behind the router,
        # so alpha has to forward into it.
        networking.interfaces.eth2.ipv4.routes = [
          {
            address = "12.0.0.0";
            prefixLength = 8;
            via = routerAddress;
          }
        ];

        # The other half of the uplink the `exitNode` flag asserts. The harness
        # addresses every VLAN interface by node number as well
        # (2001:db8:2::<number>), which for alpha is this same address; the
        # scripted backend adds addresses with `ip addr replace`, so the overlap
        # is a no-op.
        networking.interfaces.eth2.ipv6.addresses = [
          {
            address = "2001:db8:2::1";
            prefixLength = 64;
          }
        ];
        networking.interfaces.eth2.ipv6.routes = [
          {
            address = "2001:db8:99::";
            prefixLength = 48;
            via = "2001:db8:2::2";
          }
        ];

        # The gateway's nftables table is what the script inspects.
        environment.systemPackages = [ pkgs.nftables ];
      }
    ];

    beta = lib.mkMerge [
      (meshNode {
        key = ./keys/beta;
        exitNodes = [ "alpha" ];
      })

      {
        # vlan 1 only. beta is on the mesh's LAN and nothing else, so
        # 12.0.0.0/8 is reachable through the exit node or not at all.
        virtualisation.vlans = [ 1 ];

        # The declarative selection: what the daemon starts with, and what a
        # runtime `ray exit-node use home alpha` would write.
        services.rayfish.exitNode.use = "alpha";
      }
    ];

    internet = {
      # The one VLAN it shares with alpha, plus the two addresses that make it
      # the internet: the router's address on the link, and the destination on
      # its own loopback, which nothing routes to except through it.
      virtualisation.vlans = [ 2 ];

      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = routerAddress;
          prefixLength = 24;
        }
      ];
      networking.interfaces.eth1.ipv6.addresses = [
        {
          address = "2001:db8:2::2";
          prefixLength = 64;
        }
      ];

      networking.interfaces.lo.ipv4.addresses = [
        {
          address = internetAddress;
          prefixLength = 32;
        }
      ];
      networking.interfaces.lo.ipv6.addresses = [
        {
          address = "2001:db8:99::1";
          prefixLength = 128;
        }
      ];

      networking.firewall.allowedTCPPorts = [ 8080 ];

      systemd.services.exit-http = {
        description = "the internet the exit-node test reaches";
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${httpServer}";
      };
    };
  };

  testScript =
    { nodes, ... }:
    let
      # The files the daemons on the two mesh nodes are started with, from the
      # module.
      alphaConfigFile = nodes.alpha.services.rayfish.configFile;
      betaConfigFile = nodes.beta.services.rayfish.configFile;
    in
    ''
      import datetime as dt

      # Three slow VMs, a mesh that has to converge over mDNS and a relay the
      # sandbox cannot reach: every wait here is generous, so a failure means the
      # exit node did not work rather than that it was not given the time.
      timeout = dt.timedelta(seconds=180)

      start_all()

      for machine in (alpha, beta):
          machine.wait_for_unit("rayfish.service", timeout=timeout)
          # The daemon creates the TUN interface at startup: this checks the data
          # plane, not just that the unit is active.
          machine.wait_until_succeeds("ip link show rayfish0", timeout=timeout)

      internet.wait_for_unit("exit-http.service", timeout=timeout)

      # The mesh has to be up before anything can be routed through it.
      beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)

      # The module's two halves, in the files the daemons were actually started
      # with: alpha's own entry offers the exit node, beta's `[exit]` selects it.
      alphaMesh = alpha.succeed("cat ${alphaConfigFile}")
      assert "exit_node = true" in alphaMesh, alphaMesh
      betaMesh = beta.succeed("cat ${betaConfigFile}")
      assert 'use = "alpha"' in betaMesh, betaMesh

      # alpha is a gateway: the daemon installed its forwarding and NAT table.
      alpha.succeed("nft list table inet rayfish_exit")

      # And it carries beta's traffic. The answer is the source address the
      # internet host saw, so this pins the masquerade: beta's own address never
      # appears on that link, and beta has no route into 12.0.0.0/8 at all.
      seen = beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://${internetAddress}:8080/", timeout=timeout
      )
      assert seen.strip() == "${gatewayAddress}", (
          "the internet should see the gateway, not beta: " + repr(seen)
      )

      # The runtime switch, away from the exit node: no route into the internet
      # network, and nothing carrying it any more.
      beta.succeed("ray exit-node none home && ray up")
      beta.wait_until_fails(
          "curl -sf --max-time 5 http://${internetAddress}:8080/", timeout=timeout
      )

      # And back, through the same gateway.
      beta.succeed("ray exit-node use home alpha && ray up")
      seen = beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://${internetAddress}:8080/", timeout=timeout
      )
      assert seen.strip() == "${gatewayAddress}", (
          "the internet should see the gateway again: " + repr(seen)
      )
    '';
}
