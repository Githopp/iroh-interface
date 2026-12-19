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
# The last step is Tor egress, and it runs without a Tor network, which the
# sandbox has none of. Beta asks alpha for Tor with
# `irohif exit-node use home alpha --tor`, so the daemon DNATs its IPv4 TCP to
# 127.0.0.1:9040 and its DNS to 127.0.0.1:9053 and refuses the rest; on alpha,
# `tor.exitEgress.enable` is what opens those two ports on the mesh interface
# and starts a Tor client. The client here is a fake: a plain HTTP server on
# 127.0.0.1:9040 that answers every GET with "via-tor". Real Tor would look up
# the original destination on that socket and open it over a circuit; what the
# fake pins is the redirect — the request that left beta ends up on alpha's
# loopback, from alpha's mesh interface, instead of on the internet. The same
# request through the gateway's uplink answers 11.0.0.1, so the two answers tell
# the two paths apart.
#
# What the test also pins is the module's shape rather than the daemon's
# behaviour: `mesh.peers.<name>.exitNode` is an `exit_node = true` in the
# generated file, `mesh.peers.<name>.exitTor` an `exit_tor = true`,
# `exitNode.use` an `[exit]` section in it, and the choice is a
# `irohif exit-node use` away from being changed at runtime.
#
# The keys under `keys/` are the throwaway test vectors `mesh.nix` uses, so the
# node identities are the same ones; this test uses alpha and beta.
{
  pkgs,
  lib,
  meshLib,
  irohifModule,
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

  # The fake Tor TransPort, on the port a real Tor client would listen on: the
  # daemon is supposed to DNAT beta's IPv4 TCP to 127.0.0.1:9040 on alpha, and
  # this is what is there instead of Tor. Every GET is answered "via-tor", so
  # the body alone says which path the request took — the internet host would
  # have answered with an address.
  fakeTransPort = pkgs.writeText "exit-tor-transport.py" ''
    import http.server


    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"via-tor\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass


    # Loopback only, like the real thing: the socket is reachable because the
    # daemon re-targeted a packet at it, not because anything routes here.
    http.server.ThreadingHTTPServer(("127.0.0.1", 9040), Handler).serve_forever()
  '';

  # The one exit node in this test, and the one that offers Tor egress: the two
  # flags are separate ones, and this test uses them together.
  torExitNode = "alpha";

  # A node of the test mesh: the module under test, its own key as the node
  # identity, the peers it knows about, and which of them offer an exit node.
  # Both nodes declare the same list; only beta selects one.
  meshNode =
    { key, exitNodes }:
    {
      imports = [ irohifModule ];

      services.irohif = {
        enable = true;
        identityFile = "/etc/irohif-test/key";
        mesh = {
          name = "home";
          peers = lib.genAttrs nodeNames (peer: {
            key = keyOf peer;
            exitNode = lib.elem peer exitNodes;
            # Written on both nodes, since the list is the same file on both: a
            # gateway offers Tor egress to the whole mesh or to nobody.
            exitTor = peer == torExitNode;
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
      environment.etc."irohif-test/key" = {
        source = key;
        mode = "0400";
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "irohif-exit";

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

        # alpha serves the mesh's Tor egress: the module turns on a Tor client
        # with a TransPort and a DNSPort on loopback, and opens those two ports
        # on the mesh interface, which is where a redirected packet arrives.
        services.irohif.tor.exitEgress.enable = true;

        # A real Tor client would need the Tor network, and the sandbox has
        # none. The Tor daemon is therefore forced off and its TransPort is
        # replaced by a fake one — a plain HTTP server on 127.0.0.1:9040 that
        # answers "via-tor". Everything else the module configures for egress is
        # still in place: the firewall rule for 9040 and the unit ordering.
        services.tor.enable = lib.mkForce false;

        systemd.services.fake-tor-transport = {
          description = "the fake Tor TransPort the Tor-egress step reaches";
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${fakeTransPort}";
        };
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
        # runtime `irohif exit-node use home alpha` would write.
        services.irohif.exitNode.use = "alpha";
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
      alphaConfigFile = nodes.alpha.services.irohif.configFile;
      betaConfigFile = nodes.beta.services.irohif.configFile;
    in
    ''
      import datetime as dt

      # Three slow VMs, a mesh that has to converge over mDNS and a relay the
      # sandbox cannot reach: every wait here is generous, so a failure means the
      # exit node did not work rather than that it was not given the time.
      timeout = dt.timedelta(seconds=180)

      start_all()

      for machine in (alpha, beta):
          machine.wait_for_unit("irohif.service", timeout=timeout)
          # The daemon creates the TUN interface at startup: this checks the data
          # plane, not just that the unit is active.
          machine.wait_until_succeeds("ip link show iroh0", timeout=timeout)

      internet.wait_for_unit("exit-http.service", timeout=timeout)

      # The mesh has to be up before anything can be routed through it.
      beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)

      # The module's two halves, in the files the daemons were actually started
      # with: alpha's own entry offers the exit node and Tor egress, beta's
      # `[exit]` selects the node.
      alphaMesh = alpha.succeed("cat ${alphaConfigFile}")
      assert "exit_node = true" in alphaMesh, alphaMesh
      assert "exit_tor = true" in alphaMesh, alphaMesh
      betaMesh = beta.succeed("cat ${betaConfigFile}")
      assert 'use = "alpha"' in betaMesh, betaMesh

      # alpha is a gateway: the daemon installed its forwarding and NAT table.
      alpha.succeed("nft list table inet irohif_exit")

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
      beta.succeed("irohif exit-node none home && irohif up")
      beta.wait_until_fails(
          "curl -sf --max-time 5 http://${internetAddress}:8080/", timeout=timeout
      )

      # And back, through the same gateway.
      beta.succeed("irohif exit-node use home alpha && irohif up")
      seen = beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://${internetAddress}:8080/", timeout=timeout
      )
      assert seen.strip() == "${gatewayAddress}", (
          "the internet should see the gateway again: " + repr(seen)
      )

      # Tor egress, on the same gateway: beta asks for Tor, so the daemon on
      # alpha re-targets its IPv4 TCP at the TransPort on alpha's loopback and
      # its DNS at the DNSPort, and refuses everything else. The fake TransPort
      # is what answers, and "via-tor" is what only that path can answer.
      #
      # The choice reaches the gateway asynchronously — beta re-announces it
      # every 30 s — so a request can still succeed over the uplink while the
      # switch is in flight. The wait therefore matches the answer itself and
      # only returns once a request came back from the TransPort.
      beta.succeed("irohif exit-node use home alpha --tor && irohif up")
      beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://${internetAddress}:8080/ | grep -qxF via-tor",
          timeout=dt.timedelta(seconds=180),
      )

      # The table the redirect lives in, on the gateway, while the client is on
      # Tor: separate from `irohif_exit`, since only the Tor path uses it.
      alpha.succeed("nft list table inet irohif_exit_tor")

      # And back off Tor: the same request leaves through alpha's uplink again,
      # so the internet host sees the gateway's address, not Tor. The same
      # asynchrony works in reverse — until beta re-announces, alpha still
      # redirects the request at its TransPort — so this wait matches the
      # answer the uplink gives, not merely the first request that succeeds.
      beta.succeed("irohif exit-node use home alpha && irohif up")
      beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://${internetAddress}:8080/ | grep -qxF ${gatewayAddress}",
          timeout=timeout,
      )
    '';
}
