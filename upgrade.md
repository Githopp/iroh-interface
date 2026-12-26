# Upgrade: one router instead of a list of peers

This file lists what is still missing before a group of NixOS machines on
rayfish can use `irohif-cache`. The router itself is finished; the README
describes it under "Binary cache: irohif-cache".

## Goal

- Another machine is online: Nix takes over what that machine has already built.
- No other machine is online: the build goes through, without an error and without
  waiting.

Without the router, every machine is an entry of its own in
`nix.settings.substituters`. Nix asks each entry for every path and does not know
who is online. An offline machine costs a timeout and an error message, and the
same again a minute later.

## What is missing

### 1. The module has to work without the irohif daemon

The program already works with rayfish 0.5.21, because both daemons answer the
question "who is connected?" in the same way. These two lines in its
configuration file are enough:

```toml
socket = "/run/rayfish/rayfish.sock"
mesh = "home"   # the name of the network in `ray status`
```

The NixOS module `services.irohif-cache` cannot write them yet. In
`nix/cache-module.nix`:

- Add an option `socket`. Its default is the socket of the irohif daemon.
- Add an option `mesh`. Its default is `services.irohif.mesh.name`.
- Demand `services.irohif.enable` only when `socket` is not set, and make the
  service wait for `irohif.service` only then.
- Add a package that contains only the router, and let `package` choose it. Today
  the router comes with the whole irohif daemon, which a machine on rayfish would
  build and install without using it.
- Add a VM test that runs the router next to rayfish.

### 2. The system configuration has to use the router

Put this behind a flag that is off by default. With the flag off, the
configuration must stay exactly as it is.

| Setting | With the router |
|---|---|
| `services.irohif-cache` | `enable`, `socket` and `mesh` are set. `serve.enable` stays off when harmonia is already set up. |
| `substituters` | The addresses of the machines go away. The module adds `http://127.0.0.1:5005`, and the public caches stay behind it. |
| `connect-timeout`, `download-attempts` | Remove values that were only there for offline machines. They also weaken the downloads from `cache.nixos.org`. |
| `fallback`, `narinfo-cache-negative-ttl` | The module sets `true` and `60`. The README explains why. |
| harmonia, its port in the mesh firewall, signing keys, `trusted-public-keys` | No change. |

### 3. rayfish has to keep its connections open

Run this on every machine, then restart rayfish:

```bash
ray config set on-demand off
```

By default, rayfish closes a connection after two minutes without traffic. The
machine is then `Idle`, and the router does not ask it although it is online. One
machine with the default is enough to close the connection for both sides.

The default saves battery, so a laptop may keep it. The laptop and the other
machines can then use each other's caches only while there is other traffic
between them.

## Order

1. Build part 1, and push it, so that the system configuration can use it.
2. Build part 2 with the flag off everywhere.
3. Do part 3 on all machines.
4. Turn the flag on for one machine and go through the checks below.
5. Turn it on for the other machines, one at a time. After a few days without
   errors, make it the default.

## Checks

Before a rebuild, `nix eval` of `nix.settings.substituters` shows the old list with
the flag off, and the router followed by the public caches with the flag on.

On the machine, after the rebuild:

- `curl -s http://127.0.0.1:5005/nix-cache-info` prints `Priority: 30`: the router
  runs, and Nix asks it before `cache.nixos.org` (40).
- `nix path-info --store http://127.0.0.1:5005 <store path>` prints the path when a
  machine that is online has it.
- With another machine online, a rebuild takes over what that machine has built.
- With all other machines offline, a rebuild prints no error about them.

## Still open

- The date from which the router is the default.
- Whether the router should wake up machines that are `Idle`. Any packet to such a
  machine opens the connection again, so a short question from the router would do
  it, and part 3 would no longer be needed.
- Sending a finished build to the other machines, for example with
  `nix copy --to ssh://<machine>`. The router only fetches.
- Not tested so far: real machines, about ten of them, connections over the
  internet or a relay, and a second VPN next to the mesh. The tests ran in two
  virtual machines on one network.
