//! `irohif addr`: the node id and mesh address for an SSH ed25519 public key.
//!
//! Purely local arithmetic — the daemon is never contacted — because this is
//! the computation a NixOS configuration repeats at evaluation time with
//! `builtins.hashString "sha256"`. Printing it beside the derivation is the
//! quickest way to check that the two agree.

use std::fmt;
use std::net::Ipv6Addr;
use std::path::Path;
use std::str::FromStr;

use anyhow::Context;

use crate::*;
use iroh_interface::ssh_key;

/// The key read when the command is given no argument.
pub(crate) const HOST_KEY_PATH: &str = "/etc/ssh/ssh_host_ed25519_key.pub";

/// What `irohif addr` prints, in both formats. The field names are the JSON keys.
#[derive(serde::Serialize)]
struct AddrOutput {
    ssh_key: String,
    endpoint_id: String,
    address: Ipv6Addr,
}

impl fmt::Display for AddrOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "key      {}", self.ssh_key)?;
        writeln!(f, "id       {}", self.endpoint_id)?;
        writeln!(f, "address  {}", self.address)
    }
}

/// `irohif addr [KEY]`.
pub(crate) fn cmd_addr(args: &[String]) -> Result<()> {
    let id = resolve_key(args)?;
    printout(&AddrOutput {
        ssh_key: ssh_key::openssh_public_key(&id),
        endpoint_id: id.to_string(),
        address: membership::derive_ipv6(&id),
    })
}

/// The identity named by the command line: a public key line (or a bare blob),
/// a path to a file holding one, or an endpoint id. With no argument, this
/// host's SSH host key.
///
/// The positional is taken as several words so an unquoted key line works, and
/// the joined string is what each form is tried against. A path wins only when
/// it names an existing file, so a typo'd path still fails as a key.
fn resolve_key(args: &[String]) -> Result<EndpointId> {
    let joined = args.join(" ");
    let input = match args {
        [] => read_key_file(Path::new(HOST_KEY_PATH))?,
        [only] if Path::new(only).is_file() => read_key_file(Path::new(only))?,
        _ => joined,
    };
    match ssh_key::parse_public_key(&input) {
        Ok(id) => Ok(id),
        Err(reason) => match EndpointId::from_str(input.trim()) {
            Ok(id) => Ok(id),
            Err(_) => Err(anyhow::anyhow!(
                "could not read an SSH ed25519 public key from `{}` ({reason}); expected an \
                 `ssh-ed25519 AAAA... [comment]` line, a bare base64 blob, a path to a \
                 `.pub` file, or an iroh endpoint id",
                input.trim()
            )),
        },
    }
}

/// The first non-empty line of `path`, which is the key in a `sshd` `.pub`
/// file.
fn read_key_file(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("{} holds no public key", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C vec1";
    const HEX: &str = "b9b0eb7123336b5a3d5f87adb4b10d9456785d8ad67b1245db4d59843b19fe82";
    const ADDRESS: &str = "2ac:7ac7:48c0:c095:656b:f3ae:3aa:52b3";

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn assert_key(args: &[String]) {
        let id = resolve_key(args).expect("resolves");
        assert_eq!(id.to_string(), HEX, "{args:?}");
        assert_eq!(membership::derive_ipv6(&id).to_string(), ADDRESS);
    }

    #[test]
    fn every_accepted_form_names_the_same_key() {
        assert_key(&args(&[KEY]));
        // Split on whitespace, as an unquoted shell word list arrives.
        assert_key(&args(&KEY.split_whitespace().collect::<Vec<_>>()));
        // A bare base64 blob.
        assert_key(&args(&[
            "AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C",
        ]));
        // The iroh endpoint id.
        assert_key(&args(&[HEX]));
    }

    #[test]
    fn a_file_path_reads_the_first_non_empty_line() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("ssh_host_ed25519_key.pub");
        std::fs::write(&path, format!("\n\n{KEY}\n")).expect("write the key");
        assert_key(&args(&[path.to_str().expect("utf-8 path")]));
    }

    #[test]
    fn the_output_is_the_three_documented_fields() {
        let out = AddrOutput {
            ssh_key: KEY.to_string(),
            endpoint_id: HEX.to_string(),
            address: ADDRESS.parse().expect("a literal address"),
        };
        assert_eq!(
            out.to_string(),
            format!("key      {KEY}\nid       {HEX}\naddress  {ADDRESS}\n")
        );
        let json = serde_json::to_value(&out).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({
                "ssh_key": KEY,
                "endpoint_id": HEX,
                "address": ADDRESS,
            })
        );
    }

    #[test]
    fn an_rsa_key_is_rejected() {
        let err = resolve_key(&args(&[
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ== me@example",
        ]))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("only ssh-ed25519 keys are supported, got ssh-rsa"),
            "{err}"
        );
    }

    #[test]
    fn something_that_is_no_key_at_all_is_an_error() {
        let err = resolve_key(&args(&["not-a-key"])).unwrap_err().to_string();
        assert!(
            err.contains("could not read an SSH ed25519 public key"),
            "{err}"
        );
        // The message says what was expected, in every accepted form.
        for form in [
            "`ssh-ed25519 AAAA... [comment]` line",
            "bare base64 blob",
            "path to a `.pub` file",
            "iroh endpoint id",
        ] {
            assert!(err.contains(form), "{form} missing from {err}");
        }
        // A path that does not exist is not read; it fails as the key it is
        // not, and the message names what was rejected.
        let err = resolve_key(&args(&["/nonexistent/host.pub"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("`/nonexistent/host.pub`"), "{err}");
    }
}
