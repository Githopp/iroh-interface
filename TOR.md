# Tor transport

This guide is for the operator of an iroh-interface mesh. It explains what
`services.irohif.tor.transport.enable` does, which paths the mesh packets take
with it on, what each path gains and loses, and where the limits are.

## Summary

**What it is.** With the Tor transport on, each node also listens on a Tor
onion service and dials its peers' onion services. A node's onion address is
derived from its SSH host key, so every peer that has the key can compute it.
Nothing has to be looked up before a peer can reach the node. The mesh traffic
(QUIC) runs over the local Tor daemon as one TCP stream. Tor is added next to
the other paths. It does not replace them.

**What it is not.** It is not Tor egress through an exit node, which is the
other half of the README's Tor section. It carries only traffic between mesh
peers. It is not an anonymity mode either: peers still learn each other's IP
addresses as soon as a direct UDP path works. See "What Tor protects" below.

## The three kinds of path

| Path       | Needs                            | Speed                      | Peers see                    |
|------------|----------------------------------|----------------------------|------------------------------|
| Direct UDP | A UDP route: a public address,   | Fastest of the three       | Each other's IP and UDP port |
|            | a punched hole, or the same LAN  |                            |                              |
| iroh relay | A relay URL both nodes reach     | Slower than direct UDP,    | The relay's address; the     |
|            |                                  | usually faster than Tor    | relay sees both addresses    |
| Tor        | A running Tor daemon per node    | Slow: high latency, low    | Not each other's IP address  |
|            |                                  | throughput                 |                              |

Direct UDP and Tor form the primary tier when the transport is on. The iroh
relay is the backup tier. The next section shows how iroh chooses.

## How a connection comes up with Tor on

1. **The daemon starts its onion service.** It connects to Tor's ControlPort at
   `127.0.0.1:9051` and creates an ephemeral onion service. Port 9999 of that
   service points at a local TCP listener of the daemon. The daemon keeps the
   control connection open while it runs, because Tor deletes such a service
   when the connection that created it closes. An earlier version dropped that
   connection, so the Tor path never worked. That is fixed.

2. **Without Tor, the mesh does not start.** If the ControlPort is not reachable,
   the daemon fails with "failed to create Tor transport — is Tor running with
   ControlPort 9051?", and systemd restarts it.

3. **The onion descriptor is published.** Before a peer can reach the node, the
   node's Tor must build its intro circuits and publish its descriptor. In the
   VM test's private Tor network this took about a second. On the public Tor
   network it takes longer.

4. **The dialler needs no lookup.** The mesh file holds each peer's public key,
   and the onion address follows from that key. The dialler goes straight to
   `<onion>.onion`, port 9999.

5. **The stream crosses Tor.** The dialling daemon connects through the local
   SOCKS port `127.0.0.1:9050`. The stream goes through Tor's circuits to the
   peer's onion service, and the peer's daemon accepts it on its local listener.

6. **QUIC runs over the stream.** The QUIC packets, which normally travel as UDP
   datagrams, are packed into this one TCP stream. The first connection between
   the two nodes runs over whichever path answers first: Tor, a relay, or direct
   UDP when a direct address is already known, as on a shared LAN.

7. **The nodes hole-punch.** Over that connection, iroh sends each side's
   candidate addresses. Both sides send UDP at each other at the same time, so
   their NATs and firewalls let the replies in. iroh retries every 5 seconds
   when the candidates change.

8. **iroh picks the path.** Direct UDP wins as soon as it works, and the traffic
   moves to it. Otherwise the traffic stays on Tor. The iroh relay carries the
   traffic only when neither direct UDP nor Tor works.

## The modes

The four modes differ in one thing: which path carries the traffic. Each diagram
shows the path the mesh packets take between `alpha` and `beta`.

### a. Tor off (the default)

With the transport unset, the mesh uses direct UDP, with the iroh relay as the
fallback. Tor is not involved.

```text
  alpha                                             beta
    |                                                 |
    |=========== direct QUIC over UDP ===============>|   first choice
    |                                                 |
    |----> beta's home relay (relay.home.example) --->|   fallback, only
                                                          when UDP fails
```

**Gains**

- The fastest path there is, once hole punching works.
- The mesh starts even when Tor is down or not installed.
- No onion service and no Tor circuits to build.

**Loses**

- Without a reachable address or a working punch, the peers depend on a relay.
- The peers see each other's IP addresses on a direct path.
- The relay sees both nodes' addresses.

### b. Tor on, hole punching works

Tor, or a relay, is only the meeting point. The first connection runs over it.
Once the candidate addresses are exchanged, the traffic moves to direct UDP and
stays there.

```text
  alpha                                             beta
    |  1. first connection, over Tor (or a relay)     |
    |  ~~~~~~~~~~~~~ Tor onion service ~~~~~~~~~~~~~~>|
    |  2. candidate addresses sent inside it;         |
    |     both sides send UDP at once                 |
    |  3. direct QUIC over UDP (punched)              |
    |<===============================================>|   used from now on
```

**Gains**

- Direct speed after the punch: the traffic no longer goes through Tor.
- First contact works without an iroh relay and without an open port.
- QUIC stays encrypted end to end, as without Tor.

**Loses**

- The peers see each other's IP addresses once the direct path is up.
- Tor must run on both nodes, and the mesh does not start without it.
- First contact over Tor is slower than over a relay, because the onion
  descriptor must be published and fetched first.

### c. Tor on, hole punching fails

Tor carries the traffic. The relay stays unused while Tor works, even when the
relay is faster, because Tor is in the higher tier.

```text
  alpha                                             beta
  daemon                                            daemon
    |                                                 ^
    v                                                 |
  Tor, SOCKS 127.0.0.1:9050         Tor, onion service port 9999
    |                                                 ^
    +--> Tor relays, about three per side -----------+
         meet at a rendezvous point

    QUIC packets travel as one TCP stream through this path
```

**Gains**

- The mesh works with no reachable address: no open port, no public IP and no
  relay.
- On this path, neither peer sees the other's IP address.

**Loses**

- Speed: high latency and low throughput.
- The packets share one TCP stream, so a loss on the Tor side holds up the
  packets behind it until TCP resends the lost one.
- A faster relay is not used while Tor works. Changing that order needs a
  custom path selector in irohif.
- Tor must run on both nodes.

### d. Only Tor gets through

This is the case where a network blocks direct UDP and the iroh relays, or where
the VM test's sandbox has no internet. Tor carries everything because it is the
only path left. There is no "Tor only" setting: iroh simply has no other path.

```text
  alpha                                             beta
    |  X  direct UDP: blocked or no route            |
    |  X  relay.home.example: unreachable            |
    |  Tor: SOCKS 9050 -> Tor relays -> onion 9999 ~~>|  all
```

**Gains**

- The peers can still reach each other on a network that blocks UDP and the
  relays, if Tor itself gets through.
- On this path, neither peer sees the other's IP address.

**Loses**

- Everything is slow, because all packets go as one TCP stream over Tor.
- No direct path and no relay fallback: a Tor outage cuts the mesh off.
- Only the VM test's private Tor network has been checked. Behaviour on the
  public Tor network, and on a real network that blocks UDP, is untested.

## What Tor protects

**What Tor hides.** On the Tor path, the peers do not see each other's IP
address. An observer on either side's network sees Tor traffic, and does not see
who talks to whom in the mesh over that path.

**What the content gets.** The mesh traffic is QUIC, encrypted end to end
between the two nodes' keys on every path. Tor adds no secrecy to the content.

**What Tor does not hide.**

- Once hole punching works, the peers see each other's IP addresses.
- mDNS on the LAN still runs, so nodes on one network find each other directly.
- By default, each node publishes its record (home relay and addresses) to
  iroh's discovery service (`dns.iroh.link`, via pkarr) and to the BitTorrent
  mainline DHT. The `discovery-dns` setting controls this.
- The onion address is not secret. `ssh-keyscan` fetches the host key, and the
  onion address follows from it. Reaching the onion service does not admit a
  stranger, though: the daemon only accepts the keys in the mesh file.
- There is no Tor-only mode. Tor is added next to the other paths.

## Limits

- Not an exit node and not an anonymity mode. See the summary.
- Tor is slow. An onion-service connection goes through about six Tor relays.
- The packets share one TCP stream, so a loss on the Tor side delays the packets
  behind it.
- iroh's default selector decides the path: direct UDP and Tor compete on
  round-trip time, which direct wins in practice, and the relay is only the
  fallback. irohif offers no other order.
- Every node should set the transport. A peer without it meets the others only
  over the normal paths.
- The transport is behind the `tor` Cargo feature. The module rebuilds the
  package with `withTor = true`, the same build as `packages.irohif-tor`.

## Using your own iroh relay

The setting is `services.irohif.settings.relay`, a comma-separated list of relay
URLs. The mesh file applies every setting in replace mode, so the list is the
whole list. If it holds only your relay, there is no fallback when your relay is
down. To keep a fallback, list iroh's public relays too:

```nix
services.irohif.settings.relay = lib.concatStringsSep ", " [
  "https://relay.home.example"            # your relay
  "https://euc1-1.relay.n0.iroh.link"
  "https://use1-1.relay.n0.iroh.link"
  "https://usw1-1.relay.n0.iroh.link"
  "https://aps1-1.relay.n0.iroh.link"
];
```

**How the choice is made.** There is no priority setting, so "mine first" needs a
code change. Each node measures its latency to every relay in the list and picks
the fastest as its home relay. It switches away only when another relay is at
least a third faster. Your relay wins when it is the fastest, or close to it.

**Where traffic goes.** Traffic over a relay goes through the receiving peer's
home relay. To reach `beta`, `alpha` sends to beta's home relay. So give every
node the same list.

**Discovery is separate.** Peers learn each other's home relay and addresses from
the discovery service (`discovery-dns`). If you run only your own servers, run
your own discovery server too.

## A relay behind an onion service (not supported today)

A normal client cannot reach a `.onion` address. Only a Tor client can, so a
relay with an onion address would need Tor on every node that uses it.

**What is missing.**

- iroh's relay client can connect through an HTTP CONNECT proxy, and it passes
  the host name to the proxy unresolved. Tor's `HTTPTunnelPort` is such a proxy,
  and it resolves `.onion` names. But irohif never sets iroh's proxy option, and
  the proxy would apply to every relay, the public ones included.
- Part of a relay's job cannot cross Tor. Telling a node its public address for
  hole punching runs over UDP (QUIC address discovery).
- iroh may be unable to measure an onion relay's latency, so it may never be
  picked as home relay. This is unverified.
- With the default discovery, each node publishes its home relay URL. An onion
  relay's address would then become public.

**What it would bring.** A relay with no public IP, no open port, no domain and
no TLS certificate, which could run at home behind NAT.

**What it would cost.** A relayed packet would cross two onion-service
connections, because both peers are clients of the relay: alpha to the relay's
onion address, and beta to the relay's onion address. That is slower than the Tor transport alone, which already gives a
serverless onion path between the peers.

## How it is tested

The check is `nix build .#checks.x86_64-linux.vm-tor`, defined in
`nix/tests/tor.nix`. It runs nine VMs on one network:

- Three directory authorities (`da1` to `da3`) and four relays (`relay1` to
  `relay4`) form a private Tor network. The test brings it itself, because the
  sandbox has no internet.
- Two peers, `alpha` and `beta`, run with the transport on.

The peers' VLAN firewalls let only the Tor VMs through, and no iroh relay is
reachable. Tor is the only path between `alpha` and `beta`: mode d.

The check does three things:

1. A direct ping from one peer to the other fails.
2. Both peers ping each other's mesh address, so the mesh works both ways.
3. `alpha` pings `beta.home.iroh` by name, so Magic DNS works.
