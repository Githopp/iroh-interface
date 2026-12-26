### Performance

- A machine that drops out of the mesh without a word no longer slows down every
  cache lookup until the mesh notices. `irohif-cache` waits for it once, then leaves
  it out until it answers again, for 10 seconds at most; `silent_peer_pause_ms` in
  its configuration file changes that.
