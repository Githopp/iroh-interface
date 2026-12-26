### Fixed

- `irohif-cache` no longer turns off compression between two machines. It now tells
  the peer what Nix can unpack, so a peer that serves its store with harmonia sends
  it compressed: the same paths take less than half the traffic.
