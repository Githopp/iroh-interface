# A three-node VM test of the declarative mesh.
#
# alpha and beta are one mesh: each lists itself and the other, so each reaches
# the other's mesh address over the TUN, by `<peer>.home.iroh`, and through a port
# the module opened. mallory is an intruder: it runs the same module in a mesh of
# the same name and lists itself, alpha and beta, but their peer lists do not
# contain mallory, so a static mesh — which has no coordinator to admit anyone —
# must not let it in.
#
# What the test also pins is the module's shape rather than the daemon's
# behaviour: the interface is the one the `interface` option names, the address
# `irohif addr` prints for a key is the address Nix computed for that key, a port in
# `firewall.allowedTCPPorts` is reachable over the mesh and closed on the LAN — and
# a machine without the NixOS firewall, which alpha is, still has one on the mesh.
#
# The keys under `keys/` are throwaway test vectors, committed on purpose: they
# identify three VMs that exist only inside this test.
#
# Both peers are passed in: the module under test (`irohifModule`, i.e.
# `nixosModules.default` of the flake) and the pure-Nix address helpers
# (`meshLib`, i.e. `lib`), so the expected addresses come from the same code the
# module's `mesh.peers.<name>.address` does.
{
  pkgs,
  lib,
  meshLib,
  irohifModule,
}:
let
  # Every node of the test, and every node's public key installed on every node.
  nodeNames = [
    "alpha"
    "beta"
    "mallory"
  ];

  # A node's public key line without the newline the file ends with: this string
  # goes into the TOML peer list and is what `irohif addr` is handed.
  keyOf = node: lib.removeSuffix "\n" (builtins.readFile (./keys + "/${node}.pub"));

  # The address the daemon will use for `node`, derived at evaluation time in
  # Nix, the same way the module derives `mesh.peers.<name>.address`.
  addressOf = node: meshLib.meshAddress (keyOf node);

  alphaAddress = addressOf "alpha";
  betaAddress = addressOf "beta";

  # A web server on every address of the machine, so that nothing but a firewall
  # decides who reaches it.
  webServer = {
    systemd.services.mesh-http = {
      description = "the file the mesh test fetches";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8080 --bind ::";
        WorkingDirectory = pkgs.writeTextDir "hello" "mesh-ok";
      };
    };
  };

  # A node of the test mesh: the module under test, its own key as the node
  # identity, the peers it knows about, and the key files the test script reads.
  meshNode =
    { key, peers }:
    {
      imports = [ irohifModule ];

      services.irohif = {
        enable = true;
        identityFile = "/etc/irohif-test/key";
        mesh = {
          name = "home";
          peers = lib.genAttrs peers (peer: {
            key = keyOf peer;
          });
        };

        # The direct connection between two VMs needs iroh's UDP port open on
        # the test VLAN: without it the peers would fall back to the public
        # relay, and a test builds in a sandbox with no way to reach it.
        openFirewall = true;
      };

      # mDNS is multicast straight onto the VLAN, and it is how the two find
      # each other before the mesh exists — so their own firewalls have to let
      # it in. This is the harness's requirement, not the module's: a real
      # network usually has mDNS permitted already, or a relay to fall back on.
      networking.firewall.allowedUDPPorts = [ 5353 ];

      # Each VM has two NICs: eth0 is QEMU's user-mode network and owns the
      # default route (10.0.2.2), eth1 is the shared test VLAN that only these
      # VMs can see. iroh's mDNS sends its multicast query to 224.0.0.251 by
      # route lookup, so without this route it leaves through eth0, where no
      # other VM can hear it, and every node only ever receives its own
      # looped-back query — the peers never find each other. On a real host the
      # default route and the LAN are the same interface, so this route is a
      # fact of the two-NIC test harness, not something a deployment needs.
      networking.interfaces.eth1.ipv4.routes = [
        {
          address = "224.0.0.0";
          prefixLength = 4;
        }
      ];

      # The node identity, readable by root and nothing else; the public keys of
      # every node, so the script can ask `irohif addr` about a key it also knows
      # the Nix-computed address of.
      environment.etc = {
        "irohif-test/key" = {
          source = key;
          mode = "0400";
        };
      }
      // lib.listToAttrs (
        map (node: {
          name = "irohif-test/${node}.pub";
          value.source = ./keys + "/${node}.pub";
        }) nodeNames
      );
    };
in
pkgs.testers.runNixOSTest {
  name = "irohif-mesh";

  nodes = {
    alpha = lib.mkMerge [
      (meshNode {
        key = ./keys/alpha;
        peers = [
          "alpha"
          "beta"
        ];
      })
      webServer

      {
        # No NixOS firewall, and a port declared as if there were one: the
        # module has to warn, and the port has to stay closed to the mesh.
        networking.firewall.enable = false;
        services.irohif.firewall.allowedTCPPorts = [ 8080 ];
      }
    ];

    beta = lib.mkMerge [
      (meshNode {
        key = ./keys/beta;
        peers = [
          "alpha"
          "beta"
        ];
      })
      webServer

      {
        # A service only the mesh may reach: the module opens 8080 on the mesh
        # interface, and the NixOS firewall keeps it closed everywhere else.
        services.irohif.firewall.allowedTCPPorts = [ 8080 ];
      }
    ];

    # The intruder: it is a member of its own roster and knows about the other
    # two, which is exactly what a node that was never admitted looks like.
    mallory = meshNode {
      key = ./keys/mallory;
      peers = [
        "mallory"
        "alpha"
        "beta"
      ];
    };
  };

  testScript =
    { nodes, ... }:
    let
      # The file the daemon on alpha is started with, from the module.
      alphaConfigFile = nodes.alpha.services.irohif.configFile;

      # Whether the module says about `node` that its declared ports stay closed.
      warnsAboutPorts = node: lib.any (lib.hasInfix "those ports stay closed") node.warnings;
    in
    assert warnsAboutPorts nodes.alpha;
    assert !warnsAboutPorts nodes.beta;
    ''
      import datetime as dt
      import json

      # Three slow VMs, a mesh that has to converge over mDNS and a relay the
      # sandbox cannot reach: every wait here is generous, so a failure means the
      # mesh did not come up rather than that it was not given the time.
      timeout = dt.timedelta(seconds=180)

      start_all()

      for machine in (alpha, beta, mallory):
          machine.wait_for_unit("irohif.service", timeout=timeout)
          # The daemon creates the TUN interface at startup: this checks the data
          # plane, not just that the unit is active.
          machine.wait_until_succeeds("ip link show iroh0", timeout=timeout)

      # `irohif addr` on a public key file prints the address derived from that key,
      # which has to be the address Nix computed from the same key: this is what
      # keeps `mesh.peers.<name>.address` honest.
      printed = alpha.succeed("irohif addr /etc/irohif-test/alpha.pub")
      assert "${alphaAddress}" in printed, f"alpha's own address is not in {printed!r}"

      # The mesh itself, in both directions, over the TUN.
      alpha.wait_until_succeeds("ping -6 -c1 -W2 ${betaAddress}", timeout=timeout)
      beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)

      # A port the module opened on the mesh interface, reached over the mesh.
      alpha.wait_until_succeeds(
          "curl -sf --max-time 5 http://[${betaAddress}]:8080/hello | grep mesh-ok",
          timeout=timeout,
      )

      # The same port on beta's LAN address is closed: the interface option
      # narrows the rule, it does not open the port to the network.
      alpha.fail("curl -sf --max-time 5 http://beta:8080/hello")

      # alpha has no NixOS firewall, so irohif's own has to stand in for it: ping
      # went through above, and the web server that listens on every address is
      # out of reach until the command the warning names opens its port.
      alpha.wait_until_succeeds("curl -sf http://[::1]:8080/hello | grep mesh-ok", timeout=timeout)
      beta.fail("curl -sf --max-time 5 http://[${alphaAddress}]:8080/hello")
      alpha.succeed("irohif firewall add in allow --proto tcp --port 8080")
      beta.wait_until_succeeds(
          "curl -sf --max-time 5 http://[${alphaAddress}]:8080/hello | grep mesh-ok",
          timeout=timeout,
      )

      # Magic DNS: `<peer>.<mesh>.iroh`, answered by systemd-resolved.
      alpha.wait_until_succeeds("ping -6 -c1 -W2 beta.home.iroh", timeout=timeout)

      # The intruder: mallory lists alpha and beta, they do not list mallory, and
      # a static mesh has nobody to admit it, so its packets go nowhere.
      mallory.fail("ping -6 -c1 -W3 ${alphaAddress}")

      # And mallory never got a connection either: alpha's roster is alpha and
      # beta, so the only peer `irohif status` can list on the mesh is beta — a peer
      # it had admitted. Asking for the JSON keeps this independent of the
      # table's columns.
      status = json.loads(alpha.succeed("irohif status --json"))
      home = [net for net in status["networks"] if net["name"] == "home"]
      assert len(home) == 1, f"alpha has no single home network: {status['networks']!r}"
      peers = [peer["ipv6"] for peer in home[0]["peers"]]
      assert peers == ["${betaAddress}"], (
          f"beta should be alpha's only peer on the mesh, not {peers!r}"
      )

      # The interface is the one the `interface` option names, in the file the
      # daemon is actually started with.
      generated = alpha.succeed("cat ${alphaConfigFile}")
      assert 'interface = "iroh0"' in generated, (
          f"no interface line in the generated mesh file:\n{generated}"
      )
    '';
}
