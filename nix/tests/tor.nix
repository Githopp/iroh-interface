# A nine-VM test of the Tor mesh transport (`services.irohif.tor.transport.enable`).
#
# alpha and beta are one mesh, declared as in `mesh.nix` — mesh `home`, their
# keys from `keys/`, each listing both — plus `tor.transport.enable`, which
# carries the mesh's own connections over onion services derived from the
# peers' keys: each daemon adds an onion service for its key over Tor's
# ControlPort (127.0.0.1:9051, cookie authentication) and dials the other
# peer's onion address through the local SOCKS port (127.0.0.1:9050).
#
# The VM sandbox has no internet, so the test brings its own Tor network: da1
# to da3 are directory authorities, relay1 to relay4 are relays the authorities
# vote Guard and HSDir, and all nine VMs share one VLAN. There are no exit
# relays — onion services need none. The private-network recipe is copied from
# the pinned nixpkgs' `nixos/tests/tor.nix`: it builds the authority keys in
# derivations (no IFD), writes the DirAuthority lines at tor's ExecStartPre
# into /run/tor/dirauth.conf, and includes that file with `"%include"`. Its
# exit nodes, web server, arti client and Caddy are not needed here. Two
# deviations, both deliberate:
#
# - The Tor network is IPv4-only. The peers' VLAN firewall below drops all
#   IPv6, so advertising IPv6 ORPorts would only add connection timeouts while
#   the clients fell back to IPv4.
# - The recipe's ControlPort and cookie settings are not repeated on alpha and
#   beta: the module already sets them there, and a second ControlPort entry
#   would collide with the module's.
#
# The only path between alpha and beta is Tor. On both peers the VLAN
# interface lets IPv4 to and from the seven Tor VMs through and drops every
# other IPv4 packet and all IPv6, so no direct packet and no mDNS reaches the
# other peer; `openFirewall` stays off and the mDNS route `mesh.nix` needs is
# not added. The mesh's own traffic never crosses the VLAN directly: it goes
# through the TUN into the daemon and out through the local Tor client, which
# is loopback.
#
# What the test proves, in order: the private Tor network comes up (the
# authorities reach consensus, the relays bootstrap); both daemons come up with
# the Tor transport on; neither peer can ping the other's VLAN IPv4 address;
# and the mesh works over Tor — both mesh addresses ping both ways and
# `beta.home.iroh` answers by name. The expected mesh addresses come from
# `meshLib`, as in `mesh.nix`.
#
# The keys under `keys/` are the throwaway test vectors `mesh.nix` uses; this
# test uses alpha and beta.
{
  pkgs,
  lib,
  meshLib,
  irohifModule,
}:
pkgs.testers.runNixOSTest (
  { config, ... }:
  let
    # The private Tor network below is the pinned nixpkgs recipe
    # (`nixos/tests/tor.nix`), reduced to what this test needs; the comments
    # say where each piece comes from.

    # A node's auto-assigned VLAN IPv4 address, read from its evaluated config
    # (the recipe's `nodeIP`). Every node here is on the default VLAN 1, so
    # this is the address the DirAuthority lines, the relay settings and the
    # peers' firewall rules all name.
    nodeIP = name: config.nodes.${name}.networking.primaryIPAddress;

    daNames = [
      "da1"
      "da2"
      "da3"
    ];
    relayNames = [
      "relay1"
      "relay2"
      "relay3"
      "relay4"
    ];
    # The seven Tor network VMs: the only IPv4 peers alpha and beta may talk to.
    torNames = daNames ++ relayNames;

    # Generate all keys (both relay identity and authority) for a directory
    # authority in a single derivation — the recipe's `mkDAKeys`, minus the
    # ed25519 identity export its arti client needed. `tor --list-fingerprint`
    # generates the relay identity keys and the fingerprint file; `tor-gencert`
    # generates the authority identity key, signing key and certificate. No
    # IFD: the derivation's contents are read only by scripts running inside
    # the VMs, never at evaluation time.
    mkDAKeys =
      name:
      pkgs.runCommand "tor-da-keys-${name}"
        {
          nativeBuildInputs = [ pkgs.tor ];
        }
        ''
          DATADIR=$(mktemp -d)
          mkdir -p "$DATADIR/keys"

          # Generate relay identity keys.
          tor --list-fingerprint \
              --DataDirectory "$DATADIR" \
              --ORPort 9001 \
              --Nickname "${name}" \
              --SocksPort 0 \
              >/dev/null 2>&1

          # Generate authority keys in the keys directory.
          (
            cd "$DATADIR/keys"
            echo "" | tor-gencert --create-identity-key -m 24 \
                -a ${nodeIP name}:80 \
                --passphrase-fd 0 \
                >/dev/null 2>&1
          )

          mkdir -p $out/keys
          cp "$DATADIR/keys/"* $out/keys/

          # Relay fingerprint: the fingerprint file is "Nickname XXXX XXXX ...".
          cut -d' ' -f2- "$DATADIR/fingerprint" | tr -d ' \n' > $out/relay-fingerprint

          # v3ident from the authority certificate: "fingerprint ABCDEF...".
          grep "^fingerprint " $out/keys/authority_certificate \
              | awk '{print $2}' | tr -d '\n' > $out/v3ident
        '';

    daKeysets = lib.genAttrs daNames mkDAKeys;

    # Write /run/tor/dirauth.conf at runtime from the pre-generated key
    # derivations — the recipe's `torDirAuthExecStartPre`, with IPv4-only
    # DirAuthority lines (see the header). The store paths interpolate at
    # evaluation time, but their contents are read only when this script runs
    # in the VM. The file goes into /run/tor — tor's RuntimeDirectory, which
    # systemd bind-mounts into the service's chroot at
    # RootDirectory=/run/tor/root — so tor can read it despite
    # ProtectSystem=strict.
    torDirAuthExecStartPre = pkgs.writeShellScript "tor-dirauth-conf" ''
      set -eu
      {
      ${lib.concatMapStringsSep "\n" (name: ''
        printf 'DirAuthority %s orport=9001 v3ident=%s %s:80 %s\n' \
          ${name} \
          "$(tr -d '\n' < ${daKeysets.${name}}/v3ident)" \
          '${nodeIP name}' \
          "$(tr -d '\n' < ${daKeysets.${name}}/relay-fingerprint)"
      '') daNames}
      } > /run/tor/dirauth.conf
      chown tor:tor /run/tor/dirauth.conf
      chmod 0400 /run/tor/dirauth.conf
    '';

    # Tor settings shared by the authority and relay nodes: join the testing
    # network and load the DirAuthority lines from the include file. On alpha
    # and beta these are NOT applied whole — the module sets ControlPort and
    # CookieAuthentication there and client.enable sets the SOCKS port.
    commonTorSettings = {
      TestingTorNetwork = true;
      AssumeReachable = true;
      ControlPort = 9051;
      CookieAuthentication = true;
      "%include" = "/run/tor/dirauth.conf";
    };

    # A directory authority — the recipe's `mkDANode`. It votes Guard and
    # HSDir for the relays only: the authorities do directory serving and
    # voting, and there are no exit relays, so there is no Exit vote (onion
    # services need none).
    mkDANode = name: {
      networking.firewall.allowedTCPPorts = [
        80
        9001
      ];

      systemd.services.tor = {
        after = [ "network-online.target" ];
        requires = [ "network-online.target" ];
      };

      # Deploy the pre-generated relay and authority keys before tor starts,
      # so the relay fingerprint matches the DirAuthority lines. Runs as root
      # (the `+` prefix) so it can chown to tor:tor.
      systemd.services.tor.serviceConfig.ExecStartPre = lib.mkBefore [
        "+${pkgs.writeShellScript "tor-keys-${name}" ''
          mkdir -p /var/lib/tor/keys
          cp ${daKeysets.${name}}/keys/* /var/lib/tor/keys/
          touch /var/lib/tor/sr-state
          chown -R tor:tor /var/lib/tor
          chmod 700 /var/lib/tor /var/lib/tor/keys
          chmod 600 /var/lib/tor/keys/*
        ''}"
      ];

      services.tor = {
        enable = true;
        relay.enable = true;
        relay.role = "relay";
        settings = commonTorSettings // {
          AuthoritativeDirectory = true;
          V3AuthoritativeDirectory = true;
          Address = nodeIP name;
          Nickname = name;
          ContactInfo = "${name} <${name} AT localhost>";
          DirPort = 80;
          ORPort = [ 9001 ];
          SocksPort = 0;
          TestingDirAuthVoteGuard = lib.concatStringsSep "," relayNames;
          TestingDirAuthVoteHSDir = lib.concatStringsSep "," relayNames;
          # Onion service intro circuits need the Stable flag on every hop.
          # Without uptime history an authority gives it only to relays at or
          # above the median uptime, which the relays started after the
          # authorities never reach, so no circuit could be built. A zero
          # guarantee makes every running relay Stable.
          AuthDirVoteStableGuaranteeMinUptime = 0;
          AuthDirVoteStableGuaranteeMTBF = 0;
          V3AuthNIntervalsValid = 2;
        };
      };
    };

    # A relay — the recipe's `mkRelayNode`, IPv4-only. The authorities vote it
    # Guard and HSDir, which is what the peers' onion services need: Guard for
    # the clients' circuits, HSDir for the descriptor publication and fetch.
    mkRelayNode = name: {
      networking.firewall.allowedTCPPorts = [
        9001
        9030
      ];

      services.tor = {
        enable = true;
        relay.enable = true;
        relay.role = "relay";
        settings = commonTorSettings // {
          Address = nodeIP name;
          Nickname = name;
          ContactInfo = "${name} <${name} AT localhost>";
          DirPort = 9030;
          ORPort = [ 9001 ];
          SocksPort = 0;
          PublishServerDescriptor = "1";
          PathsNeededToBuildCircuits = "0.25";
        };
      };
    };

    # The mesh's nodes, in the peer list of both. The Tor network VMs are not
    # mesh peers.
    nodeNames = [
      "alpha"
      "beta"
    ];

    # A node's public key line without the newline the file ends with.
    keyOf = node: lib.removeSuffix "\n" (builtins.readFile (./keys + "/${node}.pub"));

    # The address the daemon will use for `node`, derived at evaluation time in
    # Nix, the same way the module derives `mesh.peers.<name>.address`.
    addressOf = node: meshLib.meshAddress (keyOf node);

    alphaAddress = addressOf "alpha";
    betaAddress = addressOf "beta";

    # A mesh peer: the module under test as in `mesh.nix` — its own key as the
    # node identity, both peers listed — plus the Tor transport and the
    # isolation below. Unlike `mesh.nix`, `openFirewall` stays off (iroh's UDP
    # port must not be open) and the mDNS route is not added: the only path
    # between the peers must be Tor.
    meshNode =
      { key }:
      {
        imports = [ irohifModule ];

        services.irohif = {
          enable = true;
          identityFile = "/etc/irohif-test/key";
          mesh = {
            name = "home";
            peers = lib.genAttrs nodeNames (peer: {
              key = keyOf peer;
            });
          };
          tor.transport.enable = true;
        };

        # The Tor client joins the private network: TestingTorNetwork and the
        # DirAuthority include, as in the recipe. ControlPort, cookie
        # authentication and the SOCKS port are deliberately not set here — the
        # module already sets the first two and client.enable the third, and a
        # second ControlPort entry would collide with the module's.
        services.tor.settings = {
          TestingTorNetwork = true;
          AssumeReachable = true;
          "%include" = "/run/tor/dirauth.conf";
          # VMs on one host build circuits in a few milliseconds, so the learned
          # circuit build timeout drops to Tor's 10 ms floor ("Set buildtimeout
          # to low value") and the onion service circuits, which take longer,
          # time out. A fixed timeout keeps them alive.
          LearnCircuitBuildTimeout = false;
          CircuitBuildTimeout = 30;
          # Onion service publication and lookup at info level in the journal,
          # so a failure in the mesh waits below shows which half broke.
          Log = "[rend]info [*]notice stdout";
        };

        # The isolation. On the VLAN interface (eth1), IPv4 to and from the
        # seven Tor VMs is let through and every other IPv4 packet and all IPv6
        # is dropped, on input and on output. No direct packet reaches the
        # other peer, and mDNS — multicast IPv4 — is dropped with the rest. The
        # mesh's own traffic is unaffected: it crosses the TUN into the daemon
        # and leaves through the local Tor client on loopback, which these
        # interface-scoped rules never match. ARP is neither IPv4 nor IPv6, so
        # the VLAN itself keeps working. The chains run ahead of the NixOS
        # firewall (priority -150 against its filter chains at 0); a drop is
        # terminal wherever it runs, and the accepts only let a packet continue
        # to the ordinary firewall, which passes the established Tor
        # connections.
        networking.nftables.enable = true;
        networking.nftables.tables.irohif-tor-isolation = {
          family = "inet";
          content = ''
            set tor_net {
              type ipv4_addr;
              elements = { ${lib.concatMapStringsSep ", " nodeIP torNames} };
            }
            chain input {
              type filter hook input priority -150; policy accept;
              iifname "eth1" ip6 saddr ::/0 drop
              iifname "eth1" ip saddr @tor_net accept
              iifname "eth1" ip saddr 0.0.0.0/0 drop
            }
            chain output {
              type filter hook output priority -150; policy accept;
              oifname "eth1" ip6 daddr ::/0 drop
              oifname "eth1" ip daddr @tor_net accept
              oifname "eth1" ip daddr 0.0.0.0/0 drop
            }
          '';
        };

        # The node identity, readable by root and nothing else.
        environment.etc."irohif-test/key" = {
          source = key;
          mode = "0400";
        };
      };
  in
  {
    name = "irohif-tor";

    # Every node runs tor, so every node gets the DirAuthority include written
    # before tor's own `--verify-config` ExecStartPre runs — the recipe's
    # `defaults` block. The `+` prefix runs the script as root in the full
    # system context so it can write into tor's RuntimeDirectory and chown the
    # file to tor:tor.
    defaults =
      { config, ... }:
      lib.mkIf config.services.tor.enable {
        systemd.services.tor.serviceConfig.ExecStartPre = lib.mkBefore [
          "+${torDirAuthExecStartPre}"
        ];
      };

    nodes =
      lib.genAttrs daNames mkDANode
      // lib.genAttrs relayNames mkRelayNode
      // {
        alpha = meshNode { key = ./keys/alpha; };
        beta = meshNode { key = ./keys/beta; };
      };

    testScript = ''
      import datetime as dt

      # Nine slow VMs and a Tor network that has to form a consensus from
      # scratch: every wait is generous, so a failure means the thing did not
      # come up rather than that it was not given the time.
      timeout = dt.timedelta(seconds=180)
      # The authorities' first vote comes one testing voting interval (150 s)
      # after start, plus the vote and dist delays, on VMs that are slow to
      # boot: ten minutes for the network to come up.
      tor_timeout = dt.timedelta(seconds=600)
      # Onion service publication in a fresh private network is slow: each
      # client must bootstrap, each daemon must publish its onion descriptor
      # to the HSDir relays, and only then can the first dial succeed. Ten
      # minutes for the mesh waits.
      mesh_timeout = dt.timedelta(seconds=600)

      # Step 1: the private Tor network, as the recipe brings it up.
      # Authorities first — the relays bootstrap into a consensus that must
      # already exist.
      for machine in (da1, da2, da3):
          machine.start()
          machine.wait_for_unit("tor.service", timeout=timeout)

      for machine in (da1, da2, da3):
          machine.wait_until_succeeds(
              "journalctl -o cat -u tor.service | grep 'Scheduling voting'",
              timeout=tor_timeout,
          )
          machine.wait_until_succeeds(
              "journalctl -o cat -u tor.service | grep 'Consensus computed; uploading signature(s)'",
              timeout=tor_timeout,
          )

      for machine in (relay1, relay2, relay3, relay4):
          machine.start()
          machine.wait_for_unit("tor.service", timeout=timeout)

      for machine in (da1, da2, da3):
          machine.wait_until_succeeds(
              "journalctl -o cat -u tor.service | grep 'Bootstrapped 100%'",
              timeout=tor_timeout,
          )

      for machine in (relay1, relay2, relay3, relay4):
          machine.wait_until_succeeds(
              "journalctl -o cat -u tor.service | grep 'Self-testing indicates your ORPort .* is reachable'",
              timeout=tor_timeout,
          )
          machine.wait_until_succeeds(
              "journalctl -o cat -u tor.service | grep 'Bootstrapped 100%'",
              timeout=tor_timeout,
          )

      # Step 2: the two peers. The module orders the daemon after tor.service
      # and the daemon builds the transport over the ControlPort, retrying
      # (Restart=on-failure) until tor listens; the journal line is the
      # transport itself, not just the unit.
      for machine in (alpha, beta):
          machine.start()
          machine.wait_for_unit("irohif.service", timeout=timeout)
          # The daemon creates the TUN interface at startup: this checks the
          # data plane, not just that the unit is active.
          machine.wait_until_succeeds("ip link show iroh0", timeout=timeout)
          machine.wait_until_succeeds(
              "journalctl -o cat -u irohif.service | grep 'Tor transport enabled'",
              timeout=timeout,
          )

      # Step 3: the isolation. The VLAN firewall lets only the Tor VMs'
      # addresses through, so a direct ping is dropped on the way out of alpha
      # and would be dropped on arrival at beta as well.
      alpha.fail("ping -c1 -W2 ${nodeIP "beta"}")
      beta.fail("ping -c1 -W2 ${nodeIP "alpha"}")

      # Step 4: the mesh over Tor, in both directions and by name. The only
      # path is the onion service each daemon published for its key.
      alpha.wait_until_succeeds("ping -6 -c1 -W2 ${betaAddress}", timeout=mesh_timeout)
      beta.wait_until_succeeds("ping -6 -c1 -W2 ${alphaAddress}", timeout=mesh_timeout)
      alpha.wait_until_succeeds("ping -6 -c1 -W2 beta.home.iroh", timeout=mesh_timeout)
    '';
  }
)
