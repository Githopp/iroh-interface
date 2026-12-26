//! One always-up Nix binary cache for an irohif mesh.
//!
//! Nix treats a substituter it cannot reach as a build error, so pointing it at
//! the cache of every peer directly breaks every build while any one peer is
//! offline. This crate is the single stable substituter instead: Nix talks to
//! it, and it asks the caches of the peers that are online right now.
//!
//! Where that peer list comes from is the one thing that varies:
//!
//! - [`daemon::DaemonPeers`] asks the local irohif daemon, which is also the
//!   only side that knows which peers hold a live connection. That is the
//!   normal source.
//! - [`StaticPeers`] is a fixed list, for a host without a running daemon and
//!   for the tests. The daemon-backed source is skipped whenever the
//!   configuration has `[[static_peers]]` entries.
//!
//! Two rules make it safe to put in front of Nix:
//!
//! - `/nix-cache-info` is answered locally, so the substituter is up and
//!   healthy even when every peer is offline.
//! - Whatever no peer can deliver is a `404`, never a `5xx`. Nix reads `404` as
//!   "not here, try the next substituter", while an error fails the build when
//!   no other cache has the path.
//!
//! A narinfo names its NAR with a relative `URL:` line. Because the NAR must
//! come from the peer that announced it (the path is only in that peer's
//! store), the router rewrites that line into `/peer/<name>/<url>` and proxies
//! the NAR through itself, streaming it rather than buffering it. A peer that
//! vanishes halfway through a NAR is the one failure that reaches Nix: the
//! download breaks off, and Nix builds the path itself when its `fallback`
//! setting is on. The NixOS module `services.irohif-cache` turns it on.

pub mod config;
pub mod daemon;
pub mod router;

pub use config::Config;
pub use daemon::DaemonPeers;
pub use router::{PeerSource, Router, StaticPeers, Upstream};
