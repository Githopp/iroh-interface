# A store path made with nothing but the shell of the Nix sandbox: two machines
# that evaluate this file get the same path, and either can build it without
# fetching anything. That is what the cache test needs to tell a download from a
# local build.
#
# `lines` sets the size, about ten bytes each. The numbers are pseudorandom, so
# that compression leaves enough to download.
{ name, lines }:
derivation {
  inherit name;
  system = "x86_64-linux";
  builder = "/bin/sh";
  args = [
    "-c"
    ''
      n=1
      i=0
      while [ "$i" -lt ${toString lines} ]; do
        n=$(((n * 1103515245 + 12345) % 2147483648))
        echo "$n"
        i=$((i + 1))
      done > "$out"
    ''
  ];
}
