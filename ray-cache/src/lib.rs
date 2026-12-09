//! One always-up Nix binary cache for a rayfish mesh.
//!
//! Nix treats a substituter it cannot reach as a build error, so pointing it at
//! the cache of every peer directly breaks every build while any one peer is
//! offline. This crate is the single stable substituter instead: Nix talks to
//! it, and it asks the caches of the peers that are online right now.
//!
//! Where that peer list comes from is the one thing that varies:
//!
//! - [`daemon::DaemonPeers`] asks the local rayfish daemon, which is also the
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
//! - A narinfo lookup answers `404` unless some peer returned `200`. Nix reads
//!   `404` as "not here, try the next substituter", while a `5xx` or a dropped
//!   connection fails the build, so a narinfo never gets one.
//!
//! A narinfo names its NAR with a relative `URL:` line. Because the NAR must
//! come from the peer that announced it (the path is only in that peer's
//! store), the router rewrites that line into `/peer/<name>/<url>` and proxies
//! the NAR through itself, streaming it rather than buffering it. A peer that
//! then cannot deliver is a `502` on the NAR only: Nix falls back for a NAR,
//! not for a narinfo.

pub mod config;
pub mod daemon;
pub mod router;

pub use config::Config;
pub use daemon::DaemonPeers;
pub use router::{PeerSource, Router, StaticPeers, Upstream};
