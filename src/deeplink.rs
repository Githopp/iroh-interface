//! Shared `irohif://` deep-link parser. Platform-agnostic: Android intents,
//! iOS URL handling, and the desktop `irohif open` subcommand all route through it.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrohifLink {
    Join(String),
    Pair(String),
}

/// Parses `irohif://<verb>/<code>` where verb is `join` or `pair`. Tolerant of
/// surrounding whitespace and a single trailing slash. The code is taken verbatim
/// (not percent-decoded); invite/pairing codes are bs58 and never contain
/// reserved characters.
pub fn parse_irohif_uri(s: &str) -> anyhow::Result<IrohifLink> {
    let s = s.trim();
    let rest = s
        .strip_prefix("irohif://")
        .ok_or_else(|| anyhow::anyhow!("not an irohif:// URI"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (verb, code) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("missing code in {s}"))?;
    anyhow::ensure!(!code.is_empty(), "empty code in {s}");
    match verb {
        "join" => Ok(IrohifLink::Join(code.to_string())),
        "pair" => Ok(IrohifLink::Pair(code.to_string())),
        other => anyhow::bail!("unknown irohif verb {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_join_and_pair() {
        assert_eq!(
            parse_irohif_uri("irohif://join/ABC123").unwrap(),
            IrohifLink::Join("ABC123".into())
        );
        assert_eq!(
            parse_irohif_uri("irohif://pair/XYZ789").unwrap(),
            IrohifLink::Pair("XYZ789".into())
        );
    }

    #[test]
    fn trailing_slash_and_whitespace_tolerated() {
        assert_eq!(
            parse_irohif_uri(" irohif://join/CODE/ ").unwrap(),
            IrohifLink::Join("CODE".into())
        );
    }

    #[test]
    fn rejects_bad_scheme_host_or_missing_code() {
        assert!(parse_irohif_uri("https://join/x").is_err());
        assert!(parse_irohif_uri("irohif://bogus/x").is_err());
        assert!(parse_irohif_uri("irohif://join/").is_err());
        assert!(parse_irohif_uri("irohif://join").is_err());
    }
}
