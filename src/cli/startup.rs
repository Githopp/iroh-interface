//! Process setup for the `irohif` binary: the root check, tracing, and the panic
//! hook.

use crate::*;

pub(crate) fn check_root() {
    #[cfg(unix)]
    {
        if uzers::get_effective_uid() == 0 || has_cap_net_admin() {
            return;
        }
        eprintln!(
            "irohif needs root or CAP_NET_ADMIN to create TUN devices. Run with sudo, or use the systemd unit (which grants CAP_NET_ADMIN to a dynamic user)."
        );
        std::process::exit(1);
    }
}

/// Whether this process holds CAP_NET_ADMIN — i.e. it is running under a
/// unit like the bundled `irohif.service`, which drops full root but keeps
/// the network-administration capability the daemon needs for TUN, routes
/// and DNS. Linux only; elsewhere this is always false.
#[cfg(target_os = "linux")]
pub(crate) fn has_cap_net_admin() -> bool {
    const CAP_NET_ADMIN: u32 = 12;
    // Read the effective capability set from /proc instead of calling
    // capget(2): libc does not expose the __user_cap_* structs portably.
    // CapEff uses one bit per capability, index 12 = CAP_NET_ADMIN.
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let Some(hex) = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:").map(str::trim))
    else {
        return false;
    };
    let Ok(effective) = u64::from_str_radix(hex, 16) else {
        return false;
    };
    effective & (1 << CAP_NET_ADMIN) != 0
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn has_cap_net_admin() -> bool {
    false
}

/// Build the tracing subscriber: one human-text console layer on stdout, and
/// nothing else. The daemon runs under systemd, which captures stdout/stderr
/// into the journal, so the process keeps no log files of its own.
pub(crate) fn init_tracing() {
    use std::io::IsTerminal;
    use tracing_subscriber::prelude::*;

    // `RUST_LOG` wins when set; otherwise the console default, which keeps the
    // per-send iroh span quiet while leaving everything else at `info`.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(format!("info,{}", iroh_interface::QUIET_HOT_PATH_LOGS))
    });

    // Color only when stdout is a terminal: under systemd stdout is a pipe to
    // journald, and ANSI escapes would end up verbatim in syslog.
    let console_layer = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stdout().is_terminal())
        .with_filter(filter);

    tracing_subscriber::registry().with(console_layer).init();
}

/// Install a fail-fast panic hook (daemon only). On any panic (including in a
/// spawned tokio task, which the runtime would otherwise swallow) it records the
/// crash (message, location, thread, backtrace) via `tracing::error!` (the
/// journal), then **aborts the process**.
///
/// Rationale: a panic is an invariant violation. For a VPN daemon, limping on with
/// a dead subsystem (e.g. a stalled forwarding loop) is worse than a clean restart,
/// and a live-but-broken process won't trip the service manager's restart. Aborting
/// lets systemd/launchd restart from known-good state; peers then reconnect. The
/// crash is captured durably, since systemd flushes the journal.
pub(crate) fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let thread = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string();
        let message = info
            .payload_as_str()
            .unwrap_or("<non-string panic payload>")
            .to_string();

        tracing::error!(
            location = %location,
            thread = %thread,
            "panic: {message}\n{backtrace}"
        );
        // Hand DNS back to the OS and remove the exit-node kernel state before
        // we abort, so a crash leaves neither a dead resolver nor an open router.
        iroh_interface::daemon::restore_host_state();

        // Print the standard panic message to stderr (journal), then fail fast so
        // the service manager restarts the daemon cleanly.
        default_hook(info);
        std::process::abort();
    }));
}

/// `irohif daemon --cleanup`: the service manager's post-stop hook.
pub(crate) fn cmd_daemon_cleanup() -> Result<()> {
    #[cfg(unix)]
    {
        match daemon::cleanup_after_exit()? {
            daemon::CleanupOutcome::Cleaned => tracing::info!("post-stop cleanup done"),
            daemon::CleanupOutcome::DaemonRunning => {
                tracing::info!("an irohif daemon is running; leaving its state alone")
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    anyhow::bail!("irohif daemon --cleanup is not used on this platform")
}

#[cfg(test)]
mod tests {
    use tracing::{Level, enabled};
    use tracing_subscriber::layer::SubscriberExt;

    /// The per-send span in `iroh::socket::transports` is off by default, while
    /// the relay and IP submodules and the rest of iroh still log at info.
    #[test]
    fn default_filter_quiets_only_the_send_span() {
        let filter = tracing_subscriber::EnvFilter::try_new(iroh_interface::DEFAULT_LOG_FILTER)
            .expect("default directives parse");
        let subscriber = tracing_subscriber::registry().with(filter);
        tracing::subscriber::with_default(subscriber, || {
            assert!(!enabled!(target: "iroh::socket::transports", Level::INFO));
            assert!(enabled!(target: "iroh::socket::transports", Level::WARN));
            assert!(enabled!(target: "iroh::socket::transports::relay::actor", Level::INFO));
            assert!(enabled!(target: "iroh::socket::transports::ip", Level::INFO));
            assert!(enabled!(target: "iroh::endpoint", Level::INFO));
        });
    }
}
