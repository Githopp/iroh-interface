//! Host-firewall primitives shared by the exit-node modules.
//!
//! The exit node edits the host firewall from the blocking pool, which needs two
//! things: run a firewall CLI and read its stdout, and tell which front-end owns
//! the ruleset so a printed fix is in the operator's own terms.

#[cfg(any(target_os = "linux", test))]
use std::process::Command;

/// A firewall front-end whose own command a printed fix must use: telling a ufw
/// user to run `iptables -I` invites a rule their next `ufw reload` silently
/// discards. Only the front-ends [`detect_manager`] can name: a bare
/// iptables/nftables host has no front-end of its own, and a fix there is the
/// failing rule printed verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Manager {
    Ufw,
    Firewalld,
}

/// Which front-end owns the ruleset, if we can tell.
#[cfg(any(target_os = "linux", test))]
pub(super) fn detect_manager(run: &mut impl FnMut(&[&str]) -> Option<String>) -> Option<Manager> {
    if run(&["ufw", "status"]).is_some_and(|s| s.contains("Status: active")) {
        return Some(Manager::Ufw);
    }
    if run(&["firewall-cmd", "--state"]).is_some_and(|s| s.trim() == "running") {
        return Some(Manager::Firewalld);
    }
    None
}

/// Run a firewall CLI and return its stdout, or `None` if it is missing or
/// exits non-zero. Read-only by itself: the caller decides what to run.
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn run(argv: &[&str]) -> Option<String> {
    let out = Command::new(argv[0]).args(&argv[1..]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_active_ufw_is_recognised_and_an_inactive_one_is_not() {
        let mut active = |args: &[&str]| match args {
            ["ufw", "status"] => Some("Status: active\n".to_owned()),
            _ => None,
        };
        assert_eq!(detect_manager(&mut active), Some(Manager::Ufw));

        let mut inactive = |args: &[&str]| match args {
            ["ufw", "status"] => Some("Status: inactive\n".to_owned()),
            _ => None,
        };
        assert_eq!(detect_manager(&mut inactive), None);
    }

    #[test]
    fn a_running_firewalld_is_recognised_and_a_host_with_none_reports_none() {
        let mut firewalld = |args: &[&str]| match args {
            ["firewall-cmd", "--state"] => Some("running\n".to_owned()),
            _ => None,
        };
        assert_eq!(detect_manager(&mut firewalld), Some(Manager::Firewalld));

        let mut bare = |_: &[&str]| None;
        assert_eq!(detect_manager(&mut bare), None);
    }

    #[test]
    fn run_returns_stdout_only_from_a_successful_command() {
        assert_eq!(run(&["printf", "ok"]), Some("ok".to_owned()));
        assert_eq!(run(&["sh", "-c", "exit 1"]), None);
        assert_eq!(run(&["rayfish-no-such-firewall-tool"]), None);
    }
}
