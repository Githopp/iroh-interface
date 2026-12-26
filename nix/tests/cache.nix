# A two-node VM test of the mesh as a Nix binary cache.
#
# alpha serves its `/nix/store` to the mesh with harmonia, signing what it
# serves with a throwaway key. beta runs `irohif-cache` — the loopback substituter
# Nix on beta is pointed at — and substitutes a path it does not have from
# alpha's cache, over the mesh, through the router. Then alpha goes away in the
# two ways a machine does: its network drops in the middle of a download, and
# its daemon is stopped. Neither may fail a build on beta, and beta has to use
# alpha's cache again once alpha is back.
#
# What the test pins is the shape of the module rather than the router's
# behaviour: the substituter really is a loopback address, its advertised
# priority really is the mesh's (ahead of cache.nixos.org's 40), the served
# port really is reachable over the mesh and a path really crosses it — and the
# Nix settings around the router really carry a build through a peer that comes
# and goes.
#
# The keys under `keys/` are the throwaway test vectors `mesh.nix` uses; the
# signing key is a throwaway pair made for this test, committed on purpose.
{
  pkgs,
  lib,
  meshLib,
  irohifModule,
}:
let
  # A node's public key line without the newline the file ends with.
  keyOf = node: lib.removeSuffix "\n" (builtins.readFile (./keys + "/${node}.pub"));

  # The address the daemon will use for `node`, derived at evaluation time in
  # Nix, the same way the module derives `mesh.peers.<name>.address`.
  alphaAddress = meshLib.meshAddress (keyOf "alpha");

  # The one path alpha has and beta does not. It is in alpha's store because it
  # is a dependency of the VM's system closure; beta's store never sees it, and
  # neither does the substituter's cache — only alpha's harmonia can serve it.
  onlyOnAlpha = pkgs.writeText "only-on-alpha" "served over the mesh";

  # The 32-character hash at the end of a store path, i.e. what follows
  # `/nix/store/` (11 characters), for the narinfo URL of that path.
  onlyOnAlphaHash = builtins.substring 11 32 (toString onlyOnAlpha);

  # A second path only alpha has. beta first asks for it while alpha is away, so
  # that Nix there has a miss to forget.
  askedWhileAway = pkgs.writeText "asked-while-away" "still on alpha";

  # A path that takes a while to download over a slow link, and that beta can
  # build itself when the download breaks off.
  slowDownload = {
    name = "slow-download";
    lines = 400000;
  };
  slowPath = import ./shell-path.nix slowDownload;

  # The signing key pair of alpha's cache, as
  # `nix-store --generate-binary-cache-key` writes it. alpha signs with the
  # secret half (through harmonia's credential directory), beta trusts the
  # public half.
  cacheSignKey = pkgs.writeText "cache-key" "cache.example.com-1:9FhO0w+7HjZrhvmzT1VlAZw4OSAlFGTgC24Seg3tmPl4gZBdwZClzTTHr9cVzJpwsRSYLTu7hEAQe3ljy92CWg==";
  cachePublicKey = "cache.example.com-1:eIGQXcGQpc00x6/XFcyacLEUmC07u4RAEHt5Y8vdglo=";

  # A node of the test mesh: the module under test, its own key as the node
  # identity, and the peers it knows about.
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

        # The direct connection between the two VMs needs iroh's UDP port open
        # on the test VLAN: without it the peers would fall back to the public
        # relay, and a test builds in a sandbox with no way to reach it.
        openFirewall = true;
      };

      # mDNS is multicast straight onto the VLAN, and it is how the two find
      # each other: their own firewalls have to let it in. The harness's
      # requirement, not the module's.
      networking.firewall.allowedUDPPorts = [ 5353 ];

      # Each VM has two NICs: eth0 is QEMU's user-mode network and owns the
      # default route (10.0.2.2), eth1 is the shared test VLAN that only these
      # VMs can see. iroh's mDNS sends its multicast query to 224.0.0.251 by
      # route lookup, so without this route it leaves through eth0, where the
      # other VM cannot hear it, and the two never find each other. On a real
      # host the default route and the LAN are the same interface, so this
      # route is a fact of the two-NIC test harness, not of a deployment.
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
  name = "irohif-cache";

  nodes = {
    alpha = lib.mkMerge [
      (meshNode {
        key = ./keys/alpha;
        peers = [
          "alpha"
          "beta"
        ];
      })

      {
        # Both halves on this node: the router (so alpha can substitute from
        # beta just as beta does from alpha), and the harmonia instance that
        # serves alpha's store to the mesh.
        services.irohif-cache = {
          enable = true;
          serve = {
            enable = true;
            openFirewall = true;
            signKeyPaths = [ cacheSignKey ];
          };
        };

        # Keeps the served paths in the VM's store and its database, which is
        # what makes them servable at all.
        system.extraDependencies = [
          onlyOnAlpha
          askedWhileAway
          slowPath
        ];

        nix.enable = true;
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

      {
        services.irohif-cache = {
          enable = true;

          # Accept what alpha's cache signs. Without this the NAR would be
          # fetched and then refused as unsigned.
          trustedPublicKeys = [ cachePublicKey ];
        };

        nix = {
          enable = true;

          # The router is the only substituter: no internet cache is tried, so
          # a path that arrives really arrived over the mesh. `mkForce` because
          # the module's own entry is a `mkBefore`, and this list replaces the
          # defaults instead of extending them.
          settings.substituters = lib.mkForce [ "http://127.0.0.1:5005" ];
        };

        environment.etc."shell-path.nix".source = ./shell-path.nix;
      }
    ];
  };

  testScript = ''
    import datetime as dt

    # Two slow VMs, a mesh that has to converge over mDNS and a relay the
    # sandbox cannot reach: every wait is generous, so a failure means the cache
    # did not work rather than that it was not given the time.
    timeout = dt.timedelta(seconds=180)

    start_all()

    for machine in (alpha, beta):
        machine.wait_for_unit("irohif.service", timeout=timeout)
        # The daemon creates the TUN interface at startup: this checks the data
        # plane the cache rides on, not just that the unit is active.
        machine.wait_until_succeeds("ip link show iroh0", timeout=timeout)

    # alpha's cache is socket-activated; beta's router is always up, by design.
    alpha.wait_for_unit("harmonia.socket", timeout=timeout)
    beta.wait_for_unit("irohif-cache.service", timeout=timeout)

    # The router's peer list is the daemon's idea of who is connected, so the
    # mesh has to be up before anything can be asked of it.
    beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)

    # The substituter answers for itself, and ranks itself ahead of
    # cache.nixos.org's 40, so a path a peer has is fetched over the mesh.
    beta.wait_until_succeeds(
        "curl -sf --max-time 5 http://127.0.0.1:5005/nix-cache-info | grep -q 'Priority: 30'",
        timeout=timeout,
    )

    # A path only alpha has, fetched through the router from alpha's harmonia.
    # `--store` keeps it out of the store the VM booted from, so it cannot be
    # satisfied locally by accident.
    beta.wait_until_succeeds(
        "nix-store --realise ${onlyOnAlpha} --store /root/other-store",
        timeout=timeout,
    )

    # A path nobody has is a 404, not an error: that is what lets Nix keep this
    # substituter in the list and move on to the next one.
    code = beta.succeed(
        "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5005/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"
    )
    assert code.strip() == "404", f"a path no peer has should be a 404, got {code!r}"

    # A NAR crosses the mesh compressed when the client can unpack it, as Nix can.
    url = beta.succeed(
        "curl -sf http://127.0.0.1:5005/${builtins.substring 11 32 (toString slowPath)}.narinfo"
        " | sed -n 's/^URL: //p'"
    ).strip()
    headers = beta.succeed(
        f"curl -sf -o /dev/null -D - -H 'Accept-Encoding: zstd' 'http://127.0.0.1:5005/{url}'"
    )
    assert "content-encoding: zstd" in headers.lower(), headers

    # alpha's network drops while beta downloads from it, as when a laptop lid
    # closes: nothing tells beta. The link is slowed down first, so that the
    # download is still running when that happens.
    alpha.succeed("tc qdisc add dev eth1 root tbf rate 2mbit burst 64kb latency 400ms")
    received = "cat /sys/class/net/iroh0/statistics/rx_bytes"
    before = int(beta.succeed(received))
    beta.succeed(
        "systemd-run --unit=cut-download --property=Type=oneshot --remain-after-exit --no-block"
        " --setenv=HOME=/root /run/current-system/sw/bin/nix-build /etc/shell-path.nix"
        " --argstr name ${slowDownload.name} --arg lines ${toString slowDownload.lines}"
        " --no-out-link --store /root/cut-store"
    )
    beta.wait_until_succeeds(f"test $({received}) -gt {before + 300_000}", timeout=timeout)
    alpha.block()

    # The build goes through all the same: the router gives the silent download
    # up, and Nix builds the path itself. The wait is well under the 300 seconds
    # after which Nix alone would have noticed.
    beta.wait_for_unit("cut-download.service", timeout=dt.timedelta(seconds=150))
    cut_log = beta.succeed("journalctl --unit=cut-download --output=cat")
    assert "building '" in cut_log, f"beta should have built the path itself:\n{cut_log}"

    # alpha is back, and so is its cache.
    alpha.unblock()
    alpha.succeed("tc qdisc del dev eth1 root")
    beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)

    # Now take the serving peer off the mesh. beta's router has to keep
    # answering — it is the one cache Nix is pointed at, so a peer leaving must
    # not become a 5xx or a dropped connection — and the path that peer served
    # has to turn into a miss.
    alpha.systemctl("stop irohif.service")

    beta.wait_until_succeeds(
        "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5005/${onlyOnAlphaHash}.narinfo | grep -qx 404",
        timeout=timeout,
    )

    # And the cache itself is still up: a build that needs something else still
    # has a substituter to ask.
    beta.wait_until_succeeds(
        "curl -sf --max-time 5 -o /dev/null http://127.0.0.1:5005/nix-cache-info",
        timeout=timeout,
    )

    # With nobody online a build goes through, and without a complaint.
    alone_log = beta.succeed(
        "nix-build /etc/shell-path.nix --argstr name alone --arg lines 1"
        " --no-out-link --store /root/alone-store 2>&1"
    )
    assert "error" not in alone_log and "warning" not in alone_log, alone_log

    # Nix asks for a path while alpha is away and hears that nobody has it. When
    # alpha is back, Nix has to ask again by itself. With its own default it
    # would believe the old answer for an hour.
    query = (
        "nix --extra-experimental-features nix-command path-info"
        " --store http://127.0.0.1:5005 ${askedWhileAway}"
    )
    beta.fail(query)
    alpha.systemctl("start irohif.service")
    beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=timeout)
    beta.wait_until_succeeds(query, timeout=timeout)
  '';
}
