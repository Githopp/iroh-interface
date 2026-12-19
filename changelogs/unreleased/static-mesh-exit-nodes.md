### Added

- Exit nodes can be declared in the `irohif daemon --config` file. Setting
  `exit_node = true` on a `[[mesh.peers]]` entry makes that peer offer internet
  access to the mesh, and `[exit] use = "<peer>"` routes this node's traffic
  through it. `irohif exit-node use` still switches the gateway at runtime; the
  file's choice applies again on the next daemon start.
