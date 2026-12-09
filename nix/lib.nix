# Pure evaluation-time mesh address helpers.
#
# A node's identity is an OpenSSH `ssh-ed25519` key and its mesh address is
# derived from that key, so a declarative peer list can be written in Nix and
# still name the addresses the daemon will actually use. The Rust half of this
# lives in `src/membership.rs` (`derive_ipv6`) and `src/ssh_key.rs`; the two
# have to agree exactly, which is why the flake's `checks.mesh-address` pins
# these functions to the vectors of the Rust test `derive_ipv6_is_pinned`.
#
# The hash input is the key's OpenSSH form — the base64 blob of the public key
# line — rather than its raw bytes, because Nix has only
# `builtins.hashString "sha256"`: no base64 decoder and no blake3. Everything
# here is a string operation, so the addresses can be computed at evaluation
# time, without building anything and without a daemon to ask.
{ lib }:
let
  # The base64 blob of an OpenSSH public key.
  #
  # Accepts the whole `ssh-ed25519 <base64> [comment]` line or the bare
  # `<base64>` blob, the two spellings `ssh_key::parse_public_key` accepts. A
  # key type other than `ssh-ed25519` is a mistake in the peer list rather than
  # an address that merely looks odd, so it is refused by name.
  base64Field =
    key:
    let
      # `<type> <base64> [comment]`. The comment is the operator's and is
      # ignored; it is what `ssh-keygen` writes after the key.
      line = builtins.match "[[:space:]]*([^[:space:]]+)[[:space:]]+([^[:space:]]+).*" key;
      # A bare blob, with no key type in front.
      bare = builtins.match "[[:space:]]*([A-Za-z0-9+/=]+)[[:space:]]*" key;
      type = if line == null then null else builtins.head line;
    in
    if line != null then
      if type == "ssh-ed25519" then
        builtins.elemAt line 1
      else
        throw "rayfish: only ssh-ed25519 keys have a mesh address, got a '${type}' key: ${key}"
    else if bare != null then
      builtins.head bare
    else
      throw "rayfish: not an SSH public key line or a base64 key blob: ${key}";

  # One address group in its shortest form: leading zeros dropped and lowercase
  # (`"067b"` is `"67b"`, `"0000"` is `"0"`). An all-zero group keeps its single
  # `0` because `::` for a lone zero group would be ambiguous.
  shortGroup =
    group:
    let
      match = builtins.match "0*([1-9a-f].*)" (lib.toLower group);
    in
    if match == null then "0" else builtins.head match;

  # The eight 4-digit hex groups of a peer's mesh address, uncompressed.
  #
  # The address is `0x02` followed by the first 15 bytes of
  # `SHA-256("rayfish-mesh-v1:" + base64)`: the `0x02` prefix puts every address
  # in `200::/7`, and the 120-bit space makes collisions practically
  # impossible.
  groupsOf =
    key:
    let
      digest = builtins.hashString "sha256" ("rayfish-mesh-v1:" + base64Field key);
      # 32 hex chars: the `02` prefix plus the first 30 of the digest.
      hex = "02" + builtins.substring 0 30 digest;
    in
    builtins.genList (i: builtins.substring (i * 4) 4 hex) 8;

  # RFC 5952 text for a list of hex groups.
  #
  # Each group is shortened, then the longest run of two or more `0` groups
  # becomes `::` — the first such run when two runs tie, and a single `0` group
  # is left alone. This mirrors `Ipv6Addr`'s `Display` impl, so an address
  # computed here reads exactly like the one a peer reports.
  #
  # It takes a plain list of strings so the compression can be pinned on
  # synthetic addresses, without a key or a hash in the way.
  compressZeroRuns =
    groups:
    let
      short = map shortGroup groups;
      count = builtins.length short;

      # Length of the run of `0` groups starting at `i`; 0 when that group is
      # not one.
      runLength = i: if i >= count || builtins.elemAt short i != "0" then 0 else 1 + runLength (i + 1);

      # Left to right, and only a strictly longer run replaces the best one, so
      # the first of two equal runs wins.
      best =
        builtins.foldl'
          (
            best: i:
            let
              len = runLength i;
            in
            if len >= 2 && len > best.len then
              {
                start = i;
                inherit len;
              }
            else
              best
          )
          {
            start = null;
            len = 0;
          }
          (builtins.genList (i: i) count);
    in
    if best.start == null then
      lib.concatStringsSep ":" short
    else
      lib.concatStringsSep ":" (lib.take best.start short)
      + "::"
      + lib.concatStringsSep ":" (lib.drop (best.start + best.len) short);
in
{
  # `meshAddress key`: the peer's mesh address as RFC 5952 text, the spelling
  # `Ipv6Addr`'s `Display` impl prints and the one `ray addr` shows.
  #
  # `key` is an OpenSSH public key line or the bare base64 blob, so a peer list
  # can copy a node's `ssh_host_ed25519_key.pub` verbatim.
  meshAddress = key: compressZeroRuns (groupsOf key);

  # `meshAddressFull key`: the same address with all eight groups written out
  # and zero-padded, which is the form nftables and `ip -6 addr` accept without
  # ambiguity.
  meshAddressFull = key: lib.concatStringsSep ":" (groupsOf key);

  # `compressZeroRuns groups`: the compression on its own, for the cases a key
  # cannot express (a leading, trailing or tied zero run), which is what the
  # flake's `checks.mesh-address` exercises.
  inherit compressZeroRuns;
}
