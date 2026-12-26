# iroh-interface

iroh-interface is a peer-to-peer mesh VPN built on [iroh](https://iroh.computer): peers
are addressed by cryptographic identity rather than by IP address, and the
overlay is IPv6-only. On this branch the mesh is fully declarative — one TOML
file, generated from NixOS options, names the mesh, every peer and every node
setting, and every node carries the same file. There is no coordinator, no
account, no invite and no control server to run: a node is a member because the
other nodes list its SSH ed25519 host key.

## What this fork is

- Linux and NixOS only. The Android, iOS, macOS and Windows apps, installers and
  release builds were removed.
- A fork of rayfish 0.5.21 reduced to a static mesh. The original dynamic
  membership — `irohif create`, `irohif join`, invites, live approval, kick — still
  exists in the binary, but a static mesh never uses it: the peer list in the
  file *is* the roster.
- Also gone: file transfer, the GUI, remote machine management, mesh SSH,
  rootless mode, self-update, the browser report and OpenTelemetry export.

A declarative mesh is a good fit for people who already write their machines in
NixOS: the peer list, the firewall rules and the address a peer is reached at all
come from the same configuration, and nothing has to be built to compute them.

## How it works

```
/etc/ssh/ssh_host_ed25519_key.pub     one line per node, copied into every peer list
        │
        │  the same key, parsed as an OpenSSH ed25519 public key
        ▼
node id  =  iroh endpoint id (ed25519 public key)
        │
        │  SHA-256("irohif-mesh-v1:" ++ base64 blob), 0x02 prefix, first 15 bytes
        ▼
mesh address  0x02xx:…   inside 200::/7
        │     irohif addr <key> and lib.meshAddress derive the same address
        │
        │  discovery: mDNS on the LAN, pkarr over DNS and iroh relays otherwise,
        │             fixed UDP port 41383 when it is free
        ▼
authenticated QUIC connection   only keys in the peer list are accepted
        │
        ▼
TUN interface iroh0             200::/7, IPv6 only, no address on the wire
        │
        ▼
Magic DNS  <peer>.<mesh>.iroh   registered with systemd-resolved
```

**Identity.** A node is an OpenSSH `ssh-ed25519` key. The private half is read by
the daemon at startup (`identity_file`); the public half is what the other nodes
list, and its ed25519 bytes are the node's iroh endpoint id. Nothing else
identifies a node: no name, no IP, no account.

**Address.** A mesh address is `0x02` followed by the first 15 bytes of
`SHA-256("irohif-mesh-v1:" + <base64 field of the public key line>)`, which puts
every address inside `200::/7`. It is never carried on the wire — every node
computes every other node's address from its key — so the same derivation exists
twice: in Rust (`derive_ipv6`) and in pure Nix (`lib.meshAddress`,
`lib.meshAddressFull`). The flake check `mesh-address` pins the two together.

**Discovery.** Peers find each other by mDNS on the local network, and otherwise
through pkarr records over DNS and iroh relays. The endpoint asks for the fixed
UDP port 41383 and falls back to an ephemeral one when it is taken, so
`openFirewall` only helps on a node that got the port it asked for. A direct
connection is preferred; a relay is the fallback.

**Connection.** The mesh is one authenticated QUIC connection per peer, negotiated
on `irohif/mesh/1`. A peer whose key is not in the list is refused at the
handshake, however it found the node: there is no coordinator that could admit
anyone, and `nix/tests/mesh.nix` asserts exactly that with a third VM.

**Data plane.** The daemon creates `iroh0`, assigns it this node's derived
address and routes the mesh addresses over it. Magic DNS puts each peer at
`<peer>.<mesh>.iroh`, which the daemon registers with systemd-resolved.

## Quick start on NixOS

Add the flake as an input:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # A checkout of this branch, or the URL of your fork of it.
    iroh-interface.url = "path:/etc/nixos/iroh-interface";
  };

  outputs = { self, nixpkgs, iroh-interface, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      modules = [
        iroh-interface.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

Then declare the mesh. This is a complete configuration for a two-node mesh named
`home`:

```nix
{ ... }:
{
  services.irohif = {
    enable = true;
    mesh = {
      name = "home";
      peers = {
        alpha.key = "ssh-ed25519 AAAA... alpha";
        beta.key = "ssh-ed25519 AAAA... beta";
      };
    };
    openFirewall = true;
  };
}
```

Rebuild both machines, then check the mesh:

```bash
irohif status              # who is connected, over which path
ping beta.home.iroh
```

The daemon brings the interface and Magic DNS up at startup; `irohif up` is only
needed after a runtime change such as `irohif exit-node use`.

Each node needs its own key in its own peer list, under the name the other nodes
use for it — the daemon takes its name from the entry whose key is its identity
and refuses to start without one. Every node carries the same list.

Reading the two things a peer entry needs:

```bash
# The public half of the node's identity: the SSH host key services.openssh
# already generates.
cat /etc/ssh/ssh_host_ed25519_key.pub

# The mesh address derived from a key (never contacts the daemon).
irohif addr /etc/ssh/ssh_host_ed25519_key.pub
```

`irohif addr` prints the key, the endpoint id and the address. In a flake that has
iroh-interface as an input, the address in a peer list is the same computation, read
from the configuration that declares the peer:

```bash
# The address derived for `beta` from its key, with no daemon involved.
nix eval --raw .#nixosConfigurations.<host>.config.services.irohif.mesh.peers.beta.address
```

`mesh.peers.<name>.address` and `mesh.peers.<name>.addressFull` are already that
value for each peer, so a firewall rule or an ssh config entry in the same
configuration can interpolate it.

## Full example configuration

Every settable option of both modules, with what each one does. A complete,
commented example flake lives in `examples/flake.nix`.

```nix
{ config, ... }:

let
  # The `ssh-ed25519 AAAA... comment` line from each node's
  # /etc/ssh/ssh_host_ed25519_key.pub.
  keys = {
    alpha = "ssh-ed25519 AAAA... alpha";
    beta = "ssh-ed25519 AAAA... beta";
    gateway = "ssh-ed25519 AAAA... gateway";
  };
in
{
  services.irohif = {
    enable = true;

    # The OpenSSH ed25519 *private* key this node is identified by. Default:
    # /etc/ssh/ssh_host_ed25519_key, the key services.openssh generates. Root
    # reads it at every start; keep it out of the Nix store.
    identityFile = "/etc/ssh/ssh_host_ed25519_key";

    # The build the unit runs. Default: this flake's package; with
    # tor.transport.enable the module rebuilds it with `withTor = true`.
    # package = pkgs.irohif-tor;

    mesh = {
      # A hostname-style label: it is the DNS label in <peer>.<mesh>.iroh and the
      # only input to the mesh's network id. The same on every node.
      name = "home";

      # The whole roster, on every node, this node included.
      peers = {
        alpha = {
          key = keys.alpha;
        };
        beta = {
          key = keys.beta;
        };
        gateway = {
          key = keys.gateway;
          # This peer offers internet access. On the gateway itself the flag is
          # what turns the machine into one; on every other node it is what
          # makes the peer selectable below.
          exitNode = true;
          # The same peer also offers Tor egress (needs exitNode = true).
          exitTor = true;
        };
      };
    };

    exitNode = {
      # Route this node's non-mesh traffic through that peer. null = direct
      # egress. The peer must carry exitNode = true, and cannot be this node.
      use = "gateway";
      # Leave through the peer's Tor client instead of its uplink: IPv4 TCP and
      # DNS only, everything else refused. Needs use, and exitTor = true on
      # that peer's entry.
      tor = false;
    };

    # The TUN device. It is also the interface the firewall rules below are
    # written against, so the two cannot drift apart.
    interface = "iroh0";

    # Open iroh's UDP port 41383 in networking.firewall, on all interfaces.
    openFirewall = true;

    firewall = {
      # Ports open on the mesh interface — and only there, never on the LAN or
      # the internet.
      allowedTCPPorts = [ 22 8080 ];
      allowedUDPPorts = [ ];
      # Or trust the mesh interface as a whole: blunt, every port on this
      # machine reachable from every listed peer.
      trusted = false;
    };

    # Node settings, by the name `irohif config` gives them. Values are strings.
    # `interface`, `firewall.enabled` (off while networking.firewall is on) and
    # `on-demand` (off) are set by the module unless overridden here; every other
    # key it omits is a default.
    settings = {
      mdns = "on";
      dns = "on";
      "firewall.default-in" = "deny";
      "firewall.default-out" = "allow";
      "firewall.reject" = "off";
    };

    # Let the mesh's own traffic past Mullvad's firewall by marking it with
    # Mullvad's split-tunnel conntrack mark; turns networking.nftables on.
    mullvad.enable = false;

    tor = {
      # The gateway half: run a Tor client with a TransPort on 127.0.0.1:9040
      # and a DNSPort on 127.0.0.1:9053 for the peers that ask this exit node
      # for Tor egress. Set it on the machine whose entry says exitTor = true.
      exitEgress.enable = false;

      # The transport half: reach peers through onion services derived from
      # their keys, dialled over the local Tor ControlPort on 127.0.0.1:9051.
      transport.enable = false;
    };
  };

  services.irohif-cache = {
    enable = true;
    # Default: the daemon's package. Also provides the `irohif` CLI.
    package = config.services.irohif.package;
    # The loopback substituter Nix is pointed at. Nothing outside this machine
    # connects to it, so the port is not opened anywhere.
    port = 5005;
    # Advertised as /nix-cache-info Priority. Lower is preferred; 30 puts the
    # mesh ahead of cache.nixos.org's 40.
    priority = 30;
    # Peers to ask, by `irohif status` name. Empty: every peer the daemon reports
    # as connected.
    peers = [ "alpha" "beta" "gateway" ];
    # Budget for one narinfo lookup per peer, in milliseconds.
    narinfoTimeout = 2000;
    # The port each peer's binary cache listens on.
    upstreamPort = 5000;

    # The public halves of the peers' cache signing keys, added to
    # nix.settings.trusted-public-keys. Without a peer's key every path from it
    # is refused as unsigned.
    trustedPublicKeys = [ "cache.example.com-1:eIGQXcGQpc00x6/..." ];

    serve = {
      # Publish this machine's /nix/store to the mesh with harmonia.
      enable = true;
      # Where peers reach it, on this machine's mesh address.
      port = 5000;
      # The secret halves of the signing keys; required when serve.enable.
      # Keep them out of the store.
      signKeyPaths = [ "/run/secrets/cache-key" ];
      # Open serve.port on the mesh interface, and only there.
      openFirewall = true;
    };
  };
}
```

`services.irohif.configFile` is read-only and is the TOML file the daemon is
started with; `services.irohif.mesh.peers.<name>.address` and `.addressFull` are
read-only too, derived from each peer's key at evaluation time.

## Features

### Firewall

The NixOS firewall is the guard on the mesh interface:
`services.irohif.firewall.allowedTCPPorts` and `.allowedUDPPorts` become
`networking.firewall.interfaces.<interface>` and `.trusted` becomes
`networking.firewall.trustedInterfaces`, so a port published to the mesh stays
closed on the LAN and on the internet. `openFirewall` is separate: it opens UDP
41383 on all interfaces so peers can connect directly instead of falling back to
a relay.

The daemon has its own userspace firewall too, and the module switches it off
(`settings."firewall.enabled" = "off"`) because the per-interface rules already
cover the interface. Setting it back to `"on"` adds rule-by-rule filtering with
`irohif firewall`, `firewall.default-in`, `firewall.default-out` and
`firewall.reject`.

**Important:** these per-interface rules are part of `networking.firewall`. With
`networking.firewall.enable = false` they do nothing, so the module leaves irohif's
own firewall on instead: it drops inbound TCP and UDP from the mesh and lets ping
through. Ports in `allowedTCPPorts` and `allowedUDPPorts` then stay closed, and
the module warns about them. Open each one once with
`irohif firewall add in allow --proto tcp --port <port>`; the daemon keeps the
rule. If you filter the mesh interface with rules of your own, set
`settings."firewall.enabled" = "off"`.

**Mullvad.** Mullvad's firewall drops every packet that does not go through its
tunnel, and its local network sharing allows private ranges only, so the mesh
(`200::/7`) and its `.iroh` names are unreachable while Mullvad is connected.
`services.irohif.mullvad.enable` marks everything entering or leaving the mesh
interface with the conntrack mark `0x00000f41` that Mullvad's split tunnelling
lets past, in an nftables table of its own (it turns on `networking.nftables`).
Traffic routed through an irohif exit node is marked along with the rest, so it
bypasses Mullvad too — which is what makes an exit node usable with Mullvad
connected. The module warns when `services.mullvad-vpn.enable` is set without it.

### Magic DNS

Every peer answers at `<peer>.<mesh>.iroh`: the name is the peer list's attribute
name plus the mesh name. The daemon registers the names with systemd-resolved
over D-Bus each time the mesh comes up, which is why the module enables
`services.resolved`. `dns` (or `irohif dns on|partial|off`) selects how much of the
resolver is taken over, and `dns-upstreams` names the forwarders used for names
outside the mesh.

### Exit nodes

A peer entry with `exit_node = true` offers internet access to the whole mesh,
and `exitNode.use` (or `[exit] use` in the TOML) selects it for this node. What
the gateway actually does:

- Enables IP forwarding and installs a NAT masquerade (the nftables table
  `irohif_exit`), so replies come back through the mesh.
- Refuses private, documentation, on-link and overlay destinations: an exit node
  is a way to the internet, not onto its own LAN.
- Gives each client an IPv4 address from the lease pool `10.65.0.0/16`, keyed by
  authenticated identity and network rather than by packet source, and persisted
  so kernel conntrack cannot deliver to a new owner.

On the client the default route points into the TUN, and answers from the
internet arrive on the mesh interface — which is why the module relaxes reverse
path filtering (`checkReversePath = "loose"`) whenever an exit node is selected.
LAN traffic stays local: a printer or a NAS on the same LAN is still reached
directly. The client's DNS goes through the tunnel too, so names are resolved
where the traffic exits.

Selection at runtime, for a node whose daemon is already up:

```bash
irohif exit-node use home gateway  # switch the gateway
irohif exit-node none home         # direct internet again
irohif up                          # apply it to the data plane
```

The file wins on the next start: the daemon reads it once, and the configured
peer comes back.

### Tor

Two independent halves, both driven by the module.

**Tor egress through an exit node.** The gateway's peer entry says
`exit_tor = true` and the gateway itself sets `tor.exitEgress.enable`; clients
select it with `exitNode.tor`, `[exit] tor = true`, or
`irohif exit-node use home gateway --tor`. The gateway DNATs a Tor client's IPv4 TCP
to its TransPort on `127.0.0.1:9040` and its DNS to its DNSPort on
`127.0.0.1:9053`, and rejects everything else — IPv6 included. Tor carries
neither UDP nor ICMP, so what Tor cannot carry is refused rather than leaking
past it: fail closed.

**Tor transport.** `tor.transport.enable` puts the mesh's own connections on
onion services derived from the peers' keys, dialled through the local Tor daemon
(`ControlPort` `127.0.0.1:9051`, authenticated by Tor's cookie file). A node then
needs no reachable address at all and works behind any NAT, at the cost of
latency; a direct path is still preferred when one is available. The transport is
cfg-gated behind the `tor` Cargo feature, so the module rebuilds the package with
`withTor = true` — the same build the flake exports as `packages.irohif-tor`.
The paths, the privacy limits and running your own relay are in [TOR.md](TOR.md).

### IPv4 bridge

The overlay is IPv6-only, so a service listening on `0.0.0.0` has an IPv4-only
socket that the kernel will never hand an IPv6 packet to. The daemon bridges it:
it binds each qualifying port on the node's own mesh address and splices accepted
connections to the host's non-loopback IPv4 address, so a wildcard listener
becomes reachable over the mesh without the service seeing a loopback client. It
is on by default (`irohif config set v4-bridge off` disables it) and `irohif v4-bridge`
shows the source address a bridged service sees and the ports currently bridged.

### Binary cache: irohif-cache

A mesh of NixOS machines is a set of binary caches, and Nix treats a substituter
it cannot reach as a build error — so pointing Nix at the peers directly breaks
every build while any one of them is offline. `irohif-cache` is one substituter that
is always up, in front of the peers that are:

- It listens on `127.0.0.1:5005` and answers `/nix-cache-info` itself, with the
  configured `priority`, so Nix never waits on a peer to decide the cache is
  healthy.
- A narinfo request is fanned out to every live peer's cache at once and the
  first `200` wins; a peer that is slow or wedged costs at most `narinfoTimeout`.
  A peer that missed an answer is then left out until it answers again, for 10
  seconds at most.
- A path no peer has, or that its peer cannot deliver, is a `404`, which Nix reads
  as "not here, try the next substituter" — not a `5xx`, which would fail the
  build.
- NARs are proxied through `/peer/<name>/...`, streamed rather than buffered,
  because the path only exists in the store of the peer that announced it. They
  stay compressed on the way.

What Nix makes of a peer that comes and goes:

| Situation | What the build does |
|---|---|
| No peer is online | The router answers `404` at once, and Nix goes on to `cache.nixos.org` or builds. No error, no waiting. |
| A peer shuts down | Its daemon says goodbye, and the router stops asking it at once. |
| A peer vanishes without a word | The daemon notices after 30 to 35 seconds. Until then the router waits `narinfoTimeout` for the peer once every 10 seconds, not on every lookup. |
| A peer vanishes during a download | The router ends the download after 30 seconds of silence. Nix prints an error, goes on to the next cache or builds the path, and leaves the router alone for 60 seconds. |
| A peer comes back, or finishes a build | Nix remembers a miss for 60 seconds, then it asks again. |

The last two rows need two Nix settings, which the module sets as defaults:
`fallback = true`, because Nix otherwise stops the build when no other cache has
the path, and `narinfo-cache-negative-ttl = 60`, because Nix otherwise remembers
for an hour that a path was not there. Nix has no such settings per cache, so both
apply to `cache.nixos.org` too.

The peer list comes from the local daemon's status over its Unix socket, so it
follows the mesh as peers come and go; `peers` pins it to a fixed subset if a
peer is slow, metered or less trusted. `serve.enable` is the other half: harmonia
publishes this machine's own `/nix/store` on its mesh address, signing narinfos
with `serve.signKeyPaths`, and the peers accept them because they list the
matching public key in `trustedPublicKeys`. harmonia listens on every address, and
the NixOS firewall is what limits it to the mesh; the module warns when that
firewall is off.

**Future.** There is no load spreading: the first peer to answer wins, so the
same fast peer serves every path it has while the others are asked anyway. Per
peer priority does not exist either — every listed peer is equal. Both want a
policy (pick the fastest responder, or the least loaded; weight peers
differently), and neither is implemented yet.

## Using it without NixOS

The daemon takes one file:

```bash
sudo irohif daemon --config /etc/irohif/mesh.toml
```

It must run as root — it opens `/dev/net/tun`, writes nftables rules, programs
routes and registers DNS names. `contrib/irohif.service` is a reference systemd
unit; the NixOS module's own unit is the supported path there. The file is read
once, at startup, and is never written to.

```toml
# /etc/irohif/mesh.toml — the whole configuration. Unknown keys are an error.
identity_file = "/etc/ssh/ssh_host_ed25519_key"

[mesh]
# A hostname-style label: the DNS label in <peer>.<mesh>.iroh, and the only
# input to the mesh's network id. The same on every node.
name = "home"

# transport = "tor"   # reach peers through onion services via the local Tor
#                     # daemon as well; needs a build with the `tor` feature

[[mesh.peers]]
name = "alpha"
key = "ssh-ed25519 AAAA... alpha"

[[mesh.peers]]
name = "gateway"
key = "ssh-ed25519 AAAA... gateway"
exit_node = true   # offers internet access to every peer in this file
exit_tor = true    # and offers Tor egress (needs exit_node = true)

[exit]
use = "gateway"    # where this node's internet traffic leaves; absent = direct
tor = false        # through that peer's Tor client instead of its uplink

[settings]
# Node settings by `irohif config` name. Everything omitted here is reset to its
# default when the daemon starts, so this is configuration, not state.
interface = "iroh0"
"firewall.enabled" = "off"   # the host's own firewall guards the interface
"on-demand" = "off"          # keep a connection to every peer, so `irohif status`
                             # can say who is online
mdns = "on"
```

The setting names are exactly the ones `irohif config get` prints:
`mdns`, `relay`, `discovery-dns`, `dns`, `quic-engine`, `mesh-offload`,
`tcp-congestion`, `quic-window-mib`, `dns-upstreams`, `on-demand`, `v4-bridge`,
`interface`, `file-auto-accept-peers`, `inbound`, `blocked`, `download-dir`,
`download-user`, `firewall.enabled`, `firewall.reject`, `firewall.default-in`
and `firewall.default-out`. An unknown name fails the daemon at startup instead
of being ignored.

## CLI you will use

| Command | What it does |
|---|---|
| `irohif status` | Networks, their peers, and whether each peer is up and over which path (`--json` for scripts). |
| `irohif addr [key]` | The node id and mesh address for an SSH ed25519 key, a `.pub` file, or this host's host key by default. |
| `irohif up` / `irohif down` | Bring the TUN and Magic DNS up, or take the data plane down while staying connected to peers. |
| `irohif exit-node use <mesh> <peer> [--tor]` / `irohif exit-node none [<mesh>]` | Select or clear the gateway; `irohif up` applies it. |
| `irohif exit-node status` | This node's offer and selection, plus the peers advertising one. |
| `irohif ping <peer>` | Live echo probes: round-trip latency, packet loss, and whether the path is direct or relayed. |
| `irohif netcheck` | Bound UDP port, home relay and latency, public addresses, IPv4/IPv6/UDP reachability. |
| `irohif mdns on\|off\|scan` | Toggle LAN discovery, or list the irohif nodes seen on this LAN. |
| `irohif v4-bridge` | The IPv4 bridge's source address and the ports it is currently bridging. |
| `irohif config get\|set\|unset` | Read, change or reset a node setting; `get` with no key lists every name. |
| `irohif version` | The crate version and the git short SHA the binary was built from. |

The remaining commands — `create`, `join`, `leave`, `invite`, `invitations`,
`kick`, `admin`, `connect`, `pair` — belong to the original dynamic membership
and are not used by a static mesh. A node's membership is its line in the peer
list, and nothing in a running mesh can change it. They are hidden from
`irohif --help` and from tab completion, but they are still present and still run.

## Limitations

- **LAN discovery is windowed.** mDNS sockets are open for 30 seconds at startup,
  right away when the node's LAN addresses change, and then on every wall-clock
  multiple of five minutes. A peer that appears later on the same LAN and is
  reachable no other way can take up to five minutes to be found.
- **Dual-stack is assumed for exit nodes.** `exit_node = true` asserts that the
  gateway has both an IPv4 and an IPv6 uplink. The offer it advertises is
  dual-stack and nothing on a static mesh probes the gateway's uplinks, so a
  single-stack gateway leaves its clients unable to reach the other family.
- **Tor egress is IPv4-only.** IPv4 TCP and DNS go through the Tor client;
  everything else, every IPv6 packet included, is refused.
- **Every node must run the same release.** The mesh protocol is version 1 and
  older versions are no longer spoken: an older peer fails the ALPN handshake
  rather than half-decoding frames.
- **The port options need the NixOS firewall.** With
  `networking.firewall.enable = false`, `firewall.allowedTCPPorts` and
  `.allowedUDPPorts` open nothing, and irohif's own firewall keeps the mesh out.
  The module warns when ports are declared anyway.
- **The cache shares results, not work in progress.** A peer serves a path once it
  is built. Two machines that build the same thing at the same time both build it.

## Development

```bash
cargo -q build                                  # --features tor for the Tor transport
cargo -q check --workspace --all-targets
cargo -q clippy --workspace --all-targets -- -D warnings
cargo -q test --workspace
cargo fmt --all -- --check
tests/e2e.sh <scenario>                         # shell, not cargo
```

Nix side: `nix develop` for the pinned toolchain, `nix fmt` (nixfmt) for the Nix
sources, `nix flake check` for `checks.mesh-address` — which pins the pure-Nix
address derivation to the vectors `derive_ipv6_is_pinned` asserts on — and the VM
tests, which are x86_64-linux only:

| Check | What it proves |
|---|---|
| `nix build .#checks.x86_64-linux.vm-mesh` | Three VMs: two peers reach each other over the mesh by address and by `beta.home.iroh`, a port opened on the mesh interface is closed on the LAN, a peer without the NixOS firewall is still guarded by irohif's own, and a third VM with the same mesh name but no listing in the others' peer lists gets in nowhere. |
| `nix build .#checks.x86_64-linux.vm-cache` | Two VMs: one serves its store with harmonia, the other substitutes a path from it through `irohif-cache`, compressed. A build goes through when the serving peer drops off in the middle of a download and when it is gone altogether, and Nix uses the peer again once it is back. |
| `nix build .#checks.x86_64-linux.vm-exit` | Three VMs on two VLANs: a client's internet traffic leaves through the gateway's uplink (the far end reports the gateway's address), the runtime switch away and back works, and Tor egress reaches a fake TransPort on the gateway. |
| `nix build .#checks.x86_64-linux.vm-tor` | Nine VMs on one VLAN: two peers reach each other over the Tor transport — onion services dialled through a private Tor network (three directory authorities, four relays) the test brings itself, since the sandbox has no internet — while their VLAN firewalls let only the Tor VMs through, so no direct packet and no mDNS reaches the other peer. |

## License

MPL-2.0. See [LICENSE](LICENSE).

iroh-interface is a fork of [github.com/rayfish/rayfish](https://github.com/rayfish/rayfish).
