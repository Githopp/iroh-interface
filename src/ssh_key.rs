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
//!
//! The private direction is [`load_private_key`]: an unencrypted OpenSSH
//! `ssh-ed25519` private key holds the same 32-byte seed iroh's
//! [`SecretKey`] is built from, so a node can take its identity straight from
//! the host key rather than minting one of its own.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iroh::{EndpointId, SecretKey};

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

/// The armor around an OpenSSH private key body.
const PRIVATE_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PRIVATE_END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// What every "openssh-key-v1" private key body starts with.
const PRIVATE_MAGIC: &[u8] = b"openssh-key-v1\0";

/// Reads an unencrypted OpenSSH `ssh-ed25519` private key from `path`.
///
/// The bytes never leave this function: the file is read, parsed, and dropped,
/// and nothing is logged or copied anywhere else.
pub fn load_private_key(path: &Path) -> anyhow::Result<SecretKey> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read SSH private key {}: {e}", path.display()))?;
    parse_private_key(&text)
        .map_err(|e| anyhow::anyhow!("read SSH private key {}: {e:#}", path.display()))
}

/// Parses an unencrypted OpenSSH `ssh-ed25519` private key ("openssh-key-v1").
///
/// Passphrase-protected keys are refused by name instead of being decoded, and
/// the two check integers catch a key whose body was mangled in transit. Every
/// length is bounds-checked, so truncated or hostile input is an error rather
/// than a panic.
pub fn parse_private_key(text: &str) -> anyhow::Result<SecretKey> {
    let body = armor_body(text)?;
    let binary = STANDARD
        .decode(body)
        .map_err(|e| anyhow::anyhow!("invalid base64 in the private key: {e}"))?;
    parse_private_body(&binary)
}

/// The base64 between the armor lines, with the line breaks removed.
fn armor_body(text: &str) -> anyhow::Result<String> {
    let start = text
        .find(PRIVATE_BEGIN)
        .ok_or_else(|| anyhow::anyhow!("missing `{PRIVATE_BEGIN}`"))?;
    let rest = &text[start + PRIVATE_BEGIN.len()..];
    let end = rest
        .find(PRIVATE_END)
        .ok_or_else(|| anyhow::anyhow!("missing `{PRIVATE_END}`"))?;
    let body: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
    if body.is_empty() {
        anyhow::bail!("the private key has no body");
    }
    Ok(body)
}

/// A cursor over the length-prefixed fields of the private key body.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// The next `len` bytes, or an error naming how much was left.
    fn take(&mut self, len: usize) -> anyhow::Result<&'a [u8]> {
        if self.data.len() < len {
            anyhow::bail!(
                "truncated private key: wanted {len} bytes, {} left",
                self.data.len()
            );
        }
        let (head, tail) = self.data.split_at(len);
        self.data = tail;
        Ok(head)
    }

    fn u32(&mut self) -> anyhow::Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// An SSH "string": a `u32` big-endian length followed by that many bytes.
    fn string(&mut self) -> anyhow::Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// Whatever is left, for the padding tail.
    fn rest(&self) -> &'a [u8] {
        self.data
    }
}

/// The body of an "openssh-key-v1" private key, after the armor is gone.
fn parse_private_body(binary: &[u8]) -> anyhow::Result<SecretKey> {
    let mut outer = Reader::new(binary);
    if outer.take(PRIVATE_MAGIC.len())? != PRIVATE_MAGIC {
        anyhow::bail!("not an OpenSSH private key: missing the `openssh-key-v1` magic");
    }
    let cipher = outer.string()?;
    let kdf = outer.string()?;
    // Consumed before the check so a truncated encrypted key still reports the
    // truncation rather than guessing at the passphrase.
    let _kdf_options = outer.string()?;
    if cipher != b"none" || kdf != b"none" {
        anyhow::bail!(
            "the key is encrypted with a passphrase; rayfish needs an unencrypted host key"
        );
    }
    let count = outer.u32()?;
    if count != 1 {
        anyhow::bail!("expected 1 key in the private key, got {count}");
    }
    let public_blob = outer.string()?;
    let section = outer.string()?;
    let outer_id = parse_blob(public_blob)?;

    let mut inner = Reader::new(section);
    let check1 = inner.u32()?;
    let check2 = inner.u32()?;
    if check1 != check2 {
        anyhow::bail!("corrupt private key: the two check integers differ");
    }
    let keytype = inner.string()?;
    if keytype != ALGORITHM {
        anyhow::bail!(
            "only ssh-ed25519 keys are supported, got {}",
            String::from_utf8_lossy(keytype)
        );
    }
    let public = inner.string()?;
    if public.len() != 32 {
        anyhow::bail!(
            "corrupt private key: the public key is {} bytes, not 32",
            public.len()
        );
    }
    let private = inner.string()?;
    if private.len() != 64 {
        anyhow::bail!(
            "corrupt private key: the private key is {} bytes, not 64",
            private.len()
        );
    }
    let _comment = inner.string()?;
    for (i, byte) in inner.rest().iter().enumerate() {
        if *byte != (i + 1) as u8 {
            anyhow::bail!("corrupt private key: bad padding after the private section");
        }
    }

    let seed: [u8; 32] = private[..32]
        .try_into()
        .expect("a 64-byte private key has a 32-byte seed before its public half");
    let secret = SecretKey::from_bytes(&seed);
    let derived = secret.public();
    if &private[32..] != public {
        anyhow::bail!("corrupt private key: the embedded public key does not match the seed");
    }
    if derived.as_bytes() != public {
        anyhow::bail!("corrupt private key: the public key does not match the private key");
    }
    if derived != outer_id {
        anyhow::bail!("corrupt private key: the outer public key does not match the private key");
    }
    Ok(secret)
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

    /// From `ssh-keygen -t ed25519 -C vec1` with no passphrase. The private
    /// bytes are a throwaway test key, only ever used here.
    const VEC1: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACC5sOtxIzNrWj1fh620sQ2UVnhditZ7EkXbTVmEOxn+ggAAAIg1k7rmNZO6
5gAAAAtzc2gtZWQyNTUxOQAAACC5sOtxIzNrWj1fh620sQ2UVnhditZ7EkXbTVmEOxn+gg
AAAEA4Q+4Hbk06tVPs5cY0yZqzekHSAIofEPrtIJkpdm8GLLmw63EjM2taPV+HrbSxDZRW
eF2K1nsSRdtNWYQ7Gf6CAAAABHZlYzEB
-----END OPENSSH PRIVATE KEY-----
";

    /// The same key, passphrase-protected (`ssh-keygen -N e`).
    const VEC1_ENCRYPTED: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDOjlYkCA
96BUIHlvjdQvjrAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPfTB4/NWn8f11jB
sUFEQyR2igr+an9KmAoDvqGO5HoxAAAAkDBObfdrTQenXjehM4Eio5s3DLDZPojtheGR/E
SRmr1IfbjQG8QHwZP3omisyP92WYY8pcIyWcGQTvxhEy/q3aX0PMMFtb3yRrEZpi+yT4rP
8P8nPYS+d+YMhUZONhfa1fEUjW1oxu81+MsQJK4FtXHSxbcRfKK9xCOjqQ6ZqYKWElAwSc
6aQIyqsXpQdrbnhg==
-----END OPENSSH PRIVATE KEY-----
";

    /// Wraps a binary body back up as an armored private key.
    fn armored(binary: &[u8]) -> String {
        format!(
            "{PRIVATE_BEGIN}\n{}\n{PRIVATE_END}\n",
            STANDARD.encode(binary)
        )
    }

    #[test]
    fn private_key_vector() {
        let secret = parse_private_key(VEC1).expect("parses");
        let expected = parse_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmw63EjM2taPV+HrbSxDZRWeF2K1nsSRdtNWYQ7Gf6C vec1",
        )
        .expect("the matching public key parses");
        assert_eq!(secret.public(), expected);
        assert_eq!(
            hex::encode(secret.public().as_bytes()),
            "b9b0eb7123336b5a3d5f87adb4b10d9456785d8ad67b1245db4d59843b19fe82"
        );
    }

    #[test]
    fn a_passphrase_encrypted_key_is_named_as_such() {
        let err = parse_private_key(VEC1_ENCRYPTED).unwrap_err().to_string();
        assert_eq!(
            err,
            "the key is encrypted with a passphrase; rayfish needs an unencrypted host key"
        );
    }

    #[test]
    fn missing_armor_is_rejected() {
        let err = parse_private_key("").unwrap_err().to_string();
        assert!(
            err.contains("missing `-----BEGIN OPENSSH PRIVATE KEY-----`"),
            "{err}"
        );

        let no_end = VEC1.replace(PRIVATE_END, "");
        let err = parse_private_key(&no_end).unwrap_err().to_string();
        assert!(
            err.contains("missing `-----END OPENSSH PRIVATE KEY-----`"),
            "{err}"
        );

        let empty = format!("{PRIVATE_BEGIN}\n\n{PRIVATE_END}\n");
        let err = parse_private_key(&empty).unwrap_err().to_string();
        assert_eq!(err, "the private key has no body");
    }

    #[test]
    fn a_truncated_body_is_an_error_not_a_panic() {
        let body = armor_body(VEC1).expect("armored");
        let half = armored(&STANDARD.decode(&body[..body.len() / 2]).unwrap_or_default());
        assert!(parse_private_key(&half).is_err());

        // A length prefix that promises far more than the body holds.
        let mut binary = PRIVATE_MAGIC.to_vec();
        binary.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = parse_private_key(&armored(&binary))
            .unwrap_err()
            .to_string();
        assert!(err.contains("truncated private key"), "{err}");

        // The magic alone: everything after it is missing.
        let err = parse_private_key(&armored(PRIVATE_MAGIC))
            .unwrap_err()
            .to_string();
        assert!(err.contains("truncated private key"), "{err}");
    }

    #[test]
    fn a_flipped_checkint_is_rejected() {
        let mut binary = STANDARD
            .decode(armor_body(VEC1).expect("armored"))
            .expect("valid base64");
        // Walk to the private section, then one u32 past checkint1.
        let mut r = Reader::new(&binary);
        r.take(PRIVATE_MAGIC.len()).unwrap();
        r.string().unwrap(); // ciphername
        r.string().unwrap(); // kdfname
        r.string().unwrap(); // kdfoptions
        r.u32().unwrap(); // key count
        r.string().unwrap(); // public key blob
        let section_start = binary.len() - r.rest().len();
        let check2 = section_start + 4;
        binary[check2] ^= 0xff;
        let err = parse_private_key(&armored(&binary))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("corrupt private key: the two check integers differ"),
            "{err}"
        );
    }

    #[test]
    fn load_private_key_reads_a_file_and_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh_host_ed25519_key");
        std::fs::write(&path, VEC1).unwrap();
        let loaded = load_private_key(&path).expect("loads");
        assert_eq!(loaded.public(), parse_private_key(VEC1).unwrap().public());

        std::fs::write(&path, VEC1_ENCRYPTED).unwrap();
        let err = load_private_key(&path).unwrap_err().to_string();
        assert!(err.contains("encrypted with a passphrase"), "{err}");
        assert!(
            err.contains(path.file_name().unwrap().to_str().unwrap()),
            "{err}"
        );

        let missing = dir.path().join("absent");
        let err = load_private_key(&missing).unwrap_err().to_string();
        assert!(err.contains("read SSH private key"), "{err}");
        assert!(err.contains("absent"), "{err}");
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
