//! The OpenSSH spelling of an Ed25519 key, and back.
//!
//! A node's identity is an Ed25519 key, and the key that humans already have on
//! disk is the SSH host key: NixOS puts it in a `.pub` file, `ssh-keygen` hands
//! it out, and an operator can read it. Configuring the mesh in terms of that
//! key means the mesh address ([`derive_ipv6`](crate::membership::derive_ipv6))
//! can be computed by a Nix expression, which is why the conversion lives here.
//!
//! The blob is the RFC 4253 wire format: a length-prefixed algorithm name
//! followed by a length-prefixed key. For a 32-byte Ed25519 key that is
//! `u32(11) || "ssh-ed25519" || u32(32) || key`, 51 bytes, whose standard
//! base64 is 68 ASCII characters (51 is a multiple of 3, so there is no
//! padding) and always starts with `AAAAC3NzaC1lZDI1NTE5AAAAI`.
//!
//! Both directions the data path needs write into fixed-size stack buffers:
//! [`public_key_base64`] is called per packet from `derive_ipv6`, so it must not
//! allocate.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iroh::EndpointId;

/// The algorithm name in an OpenSSH Ed25519 public key.
const ALGORITHM: &[u8] = b"ssh-ed25519";

/// Length of the OpenSSH public key blob: `4 + 11 + 4 + 32`.
pub const BLOB_LEN: usize = 51;

/// Length of the standard base64 of a [`BLOB_LEN`]-byte blob: `51 / 3 * 4`.
pub const BASE64_LEN: usize = 68;

/// The OpenSSH public key blob of `id`.
pub fn public_key_blob(id: &EndpointId) -> [u8; BLOB_LEN] {
    let mut blob = [0u8; BLOB_LEN];
    blob[..4].copy_from_slice(&(ALGORITHM.len() as u32).to_be_bytes());
    blob[4..15].copy_from_slice(ALGORITHM);
    blob[15..19].copy_from_slice(&32u32.to_be_bytes());
    blob[19..].copy_from_slice(id.as_bytes());
    blob
}

/// The standard base64 of [`public_key_blob`], as ASCII, on the stack.
pub fn public_key_base64(id: &EndpointId) -> [u8; BASE64_LEN] {
    let mut out = [0u8; BASE64_LEN];
    let written = STANDARD
        .encode_slice(public_key_blob(id), &mut out)
        .expect("68 bytes hold the base64 of a 51-byte blob");
    debug_assert_eq!(written, BASE64_LEN);
    out
}

/// The key as an OpenSSH public key line, `ssh-ed25519 <base64>`. No comment:
/// the comment is the operator's, and nothing here knows it.
pub fn openssh_public_key(id: &EndpointId) -> String {
    let base64 = public_key_base64(id);
    let base64 = std::str::from_utf8(&base64).expect("base64 is ASCII");
    format!("ssh-ed25519 {base64}")
}

/// Parses an SSH Ed25519 public key: either a `ssh-ed25519 <base64> [comment]`
/// line (any whitespace, comment optional) or a bare `<base64>` blob.
///
/// Other key types are rejected by name rather than as a length mismatch, and
/// the key bytes are handed to [`EndpointId::from_bytes`] so a blob that is
/// well-formed but not a valid point is refused too.
pub fn parse_public_key(input: &str) -> anyhow::Result<EndpointId> {
    let mut fields = input.split_whitespace();
    let first = fields
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty SSH public key"))?;
    let encoded = if first == "ssh-ed25519" {
        fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("`ssh-ed25519` with no key after it"))?
    } else if is_key_type(first) {
        anyhow::bail!("only ssh-ed25519 keys are supported, got {first}");
    } else {
        first
    };
    let blob = STANDARD
        .decode(encoded)
        .map_err(|e| anyhow::anyhow!("invalid base64 in the public key: {e}"))?;
    parse_blob(&blob)
}

/// Whether `word` names an SSH key type rather than being base64. The base64
/// alphabet has no `-`, so a value that starts like an algorithm name is one.
fn is_key_type(word: &str) -> bool {
    ["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|prefix| word.starts_with(prefix))
}

/// The key bytes out of an OpenSSH public key blob.
fn parse_blob(blob: &[u8]) -> anyhow::Result<EndpointId> {
    let malformed = |what: &str| anyhow::anyhow!("malformed ssh-ed25519 public key blob: {what}");
    let name_len = blob
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .ok_or_else(|| malformed("truncated before the algorithm name"))?;
    let name = name_len
        .checked_add(4)
        .and_then(|end| blob.get(4..end))
        .ok_or_else(|| malformed("truncated inside the algorithm name"))?;
    if name != ALGORITHM {
        anyhow::bail!(
            "only ssh-ed25519 keys are supported, got {}",
            String::from_utf8_lossy(name)
        );
    }
    if blob.len() != BLOB_LEN {
        anyhow::bail!(
            "malformed ssh-ed25519 public key blob: expected {BLOB_LEN} bytes, got {}",
            blob.len()
        );
    }
    let key_len = u32::from_be_bytes([blob[15], blob[16], blob[17], blob[18]]);
    if key_len != 32 {
        anyhow::bail!(
            "malformed ssh-ed25519 public key blob: key length is {key_len} bytes, not 32"
        );
    }
    let bytes: [u8; 32] = blob[19..]
        .try_into()
        .expect("a 51-byte blob has a 32-byte key after its 19-byte header");
    EndpointId::from_bytes(&bytes)
        .map_err(|e| anyhow::anyhow!("not a valid ed25519 public key: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An all-zero key is a valid Ed25519 point, so it parses and round-trips.
    fn test_id() -> EndpointId {
        EndpointId::from_bytes(&[0u8; 32]).expect("zero is a valid key")
    }

    #[test]
    fn key_vector() {
        // From `ssh-keygen`, so this pins the RFC 4253 layout rather than our
        // own opinion of it.
        let input =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C vec1";
        let id = parse_public_key(input).expect("parses");
        assert_eq!(
            hex::encode(id.as_bytes()),
            "b9b0eb7123336b5a3d5f87adb4b10d9456785d8ad67b1245db4d59843b19fe82"
        );
        assert_eq!(
            openssh_public_key(&id),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C"
        );
    }

    #[test]
    fn blob_is_the_wire_format() {
        let id = test_id();
        let blob = public_key_blob(&id);
        assert_eq!(&blob[..4], &11u32.to_be_bytes());
        assert_eq!(&blob[4..15], ALGORITHM);
        assert_eq!(&blob[15..19], &32u32.to_be_bytes());
        assert_eq!(&blob[19..], id.as_bytes());
    }

    #[test]
    fn base64_is_the_fixed_width_ascii_form() {
        let base64 = public_key_base64(&test_id());
        assert_eq!(base64.len(), BASE64_LEN);
        assert!(base64.iter().all(u8::is_ascii));
        assert!(
            base64.starts_with(b"AAAAC3NzaC1lZDI1NTE5AAAAI"),
            "{}",
            String::from_utf8_lossy(&base64)
        );
        // No padding: 51 bytes is a whole number of 3-byte groups.
        assert!(!base64.contains(&b'='));
    }

    #[test]
    fn round_trip() {
        let id = test_id();
        assert_eq!(parse_public_key(&openssh_public_key(&id)).unwrap(), id);
        // The bare blob parses to the same key.
        let base64 = public_key_base64(&id);
        let base64 = std::str::from_utf8(&base64).unwrap();
        assert_eq!(parse_public_key(base64).unwrap(), id);
    }

    #[test]
    fn any_whitespace_and_a_comment_are_fine() {
        let id = test_id();
        let base64 = public_key_base64(&id);
        let base64 = std::str::from_utf8(&base64).unwrap();
        let line = format!("  ssh-ed25519\t{base64}   me@example  \n");
        assert_eq!(parse_public_key(&line).unwrap(), id);
        // No comment at all, too.
        assert_eq!(
            parse_public_key(&format!("ssh-ed25519 {base64}")).unwrap(),
            id
        );
    }

    #[test]
    fn other_key_types_are_named() {
        for (input, expected) in [
            ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ== me", "ssh-rsa"),
            ("ecdsa-sha2-nistp256 AAAAE2VjZHNh me", "ecdsa-sha2-nistp256"),
            (
                "sk-ssh-ed25519@openssh.com AAAAZ me",
                "sk-ssh-ed25519@openssh.com",
            ),
        ] {
            let err = parse_public_key(input).unwrap_err().to_string();
            assert_eq!(
                err,
                format!("only ssh-ed25519 keys are supported, got {expected}")
            );
        }
    }

    #[test]
    fn other_key_types_in_a_bare_blob_are_named_too() {
        // `ssh-rsa` blob header: u32(7) || "ssh-rsa" || ...
        let mut blob = Vec::new();
        blob.extend_from_slice(&7u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-rsa");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[1u8; 32]);
        let input = STANDARD.encode(&blob);
        let err = parse_public_key(&input).unwrap_err().to_string();
        assert_eq!(err, "only ssh-ed25519 keys are supported, got ssh-rsa");
    }

    #[test]
    fn invalid_base64_is_rejected() {
        // `!` is not in the standard base64 alphabet.
        let err = parse_public_key("not!base64").unwrap_err().to_string();
        assert!(err.starts_with("invalid base64"), "{err}");
        let err = parse_public_key("ssh-ed25519").unwrap_err().to_string();
        assert_eq!(err, "`ssh-ed25519` with no key after it");
        let err = parse_public_key("   ").unwrap_err().to_string();
        assert_eq!(err, "empty SSH public key");
    }

    #[test]
    fn wrong_length_and_structure_are_rejected() {
        // A correct header, one byte short of a key.
        let short = &public_key_blob(&test_id())[..BLOB_LEN - 1];
        let err = parse_public_key(&STANDARD.encode(short))
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected 51 bytes, got 50"), "{err}");

        // 51 bytes, but the length prefix disagrees with the blob.
        let mut blob = public_key_blob(&test_id()).to_vec();
        blob[15..19].copy_from_slice(&31u32.to_be_bytes());
        let err = parse_public_key(&STANDARD.encode(&blob))
            .unwrap_err()
            .to_string();
        assert!(err.contains("key length is 31 bytes, not 32"), "{err}");

        // A truncated algorithm name length field.
        let err = parse_public_key(&STANDARD.encode([0u8; 2]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("truncated before the algorithm name"), "{err}");
    }

    #[test]
    fn a_blob_that_is_not_a_valid_point_is_rejected() {
        // A well-formed blob whose key bytes are not a curve point. `y = 2`
        // with a sign bit set has no matching x.
        let mut blob = public_key_blob(&test_id());
        blob[19] = 2;
        blob[50] = 0x80;
        let err = parse_public_key(&STANDARD.encode(blob))
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("not a valid ed25519 public key"), "{err}");
    }
}
