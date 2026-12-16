//! Kernel command line for a UKI build (`.cmdline` section).
//!
//! The base command line comes from `/etc/kernel/cmdline`. dracut never reads that file by itself
//!, so Ruki passes it explicitly. Each build appends exactly one `ruki.uki=<build-id>`
//! token and, optionally, extra arguments. Ruki adds none by default.
//!
//! Tokenisation follows the Linux kernel's `next_arg()`: arguments are separated by whitespace,
//! except inside double quotes. Quotes are kept verbatim in the token.

use std::fmt;

use crate::ids::BuildId;

/// Key of Ruki's per-build token.
pub const BUILD_TOKEN_KEY: &str = "ruki.uki";

/// Keys that must never appear in a Ruki UKI command line. They belong to boot loaders (GRUB's
/// `BOOT_IMAGE=`) or would load a second initrd.
pub const FORBIDDEN_KEYS: [&str; 2] = ["initrd", "BOOT_IMAGE"];

/// Maximum command-line length in bytes: x86 `COMMAND_LINE_SIZE` is 2048 *including* the
/// terminating NUL.
pub const MAX_CMDLINE_LEN: usize = 2047;

/// Invalid kernel command line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CmdlineError {
    #[error("the kernel command line is empty")]
    Empty,
    #[error("unterminated double quote starting at byte {pos}")]
    UnterminatedQuote {
        /// Byte offset of the opening quote.
        pos: usize,
    },
    #[error("control character {ch:?} at byte {pos}")]
    ControlChar {
        /// The character.
        ch: char,
        /// Its byte offset.
        pos: usize,
    },
    #[error("the kernel command line is {len} bytes long, but the maximum is {max}")]
    TooLong {
        /// Normalised length in bytes.
        len: usize,
        /// The maximum.
        max: usize,
    },
    #[error("forbidden argument {key}= in the kernel command line")]
    Forbidden { key: String },
    #[error("the base command line already contains {BUILD_TOKEN_KEY}=")]
    BuildTokenPresent,
    #[error("invalid extra argument {0:?}")]
    InvalidExtra(String),
    #[error("the kernel command line is not valid UTF-8")]
    NotUtf8,
}

/// Splits a command line into arguments like the kernel's `next_arg()`: separators are ASCII
/// whitespace outside double quotes. Arguments keep their quotes.
///
/// # Errors
///
/// [`CmdlineError::UnterminatedQuote`] or [`CmdlineError::ControlChar`] (any control character
/// other than space, `\t`, `\n`, `\r`, `\x0b`, `\x0c`).
pub fn tokenize(text: &str) -> Result<Vec<&str>, CmdlineError> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut quote_at: Option<usize> = None;
    for (pos, ch) in text.char_indices() {
        let is_space = matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c');
        if ch.is_control() && !is_space {
            return Err(CmdlineError::ControlChar { ch, pos });
        }
        if ch == '"' {
            quote_at = match quote_at {
                Some(_) => None,
                None => Some(pos),
            };
        }
        if is_space && quote_at.is_none() {
            if let Some(s) = start.take() {
                tokens.extend(text.get(s..pos));
            }
        } else if start.is_none() {
            start = Some(pos);
        }
    }
    if let Some(pos) = quote_at {
        return Err(CmdlineError::UnterminatedQuote { pos });
    }
    if let Some(s) = start {
        tokens.extend(text.get(s..));
    }
    Ok(tokens)
}

/// The key of an argument: the text before the first `=`, without a leading double quote.
#[must_use]
pub fn token_key(token: &str) -> &str {
    let t = token.strip_prefix('"').unwrap_or(token);
    t.split_once('=')
        .map_or(t, |(k, _)| k)
        .trim_end_matches('"')
}

/// The value of an argument (text after the first `=`), without surrounding double quotes.
#[must_use]
pub fn token_value(token: &str) -> Option<&str> {
    let t = token.strip_prefix('"').unwrap_or(token);
    t.split_once('=').map(|(_, v)| v.trim_matches('"'))
}

/// Values of every `ruki.uki=` argument in a command line, in order.
///
/// # Errors
///
/// As [`tokenize`].
pub fn build_token_values(text: &str) -> Result<Vec<&str>, CmdlineError> {
    Ok(tokenize(text)?
        .into_iter()
        .filter(|t| token_key(t) == BUILD_TOKEN_KEY)
        .map(|t| token_value(t).unwrap_or(""))
        .collect())
}

/// A validated kernel command line, normalised to single spaces between arguments.
#[derive(Clone, PartialEq, Eq)]
pub struct KernelCmdline {
    text: String,
}

impl KernelCmdline {
    /// Parses and normalises a command line, checking quoting, control characters and length.
    /// Forbidden keys are **not** checked here; see [`KernelCmdline::from_etc_kernel_cmdline`].
    ///
    /// # Errors
    ///
    /// [`CmdlineError::Empty`], [`CmdlineError::TooLong`], and errors from [`tokenize`].
    pub fn parse(text: &str) -> Result<Self, CmdlineError> {
        let tokens = tokenize(text)?;
        if tokens.is_empty() {
            return Err(CmdlineError::Empty);
        }
        let text = tokens.join(" ");
        check_len(&text)?;
        Ok(Self { text })
    }

    /// Parses the contents of `/etc/kernel/cmdline` as the base of a Ruki build.
    ///
    /// In addition to [`KernelCmdline::parse`], rejects [`FORBIDDEN_KEYS`] and an existing
    /// `ruki.uki=` token.
    pub fn from_etc_kernel_cmdline(text: &str) -> Result<Self, CmdlineError> {
        let base = Self::parse(text)?;
        for token in base.tokens() {
            check_token_allowed(token)?;
        }
        Ok(base)
    }

    /// Same as [`KernelCmdline::from_etc_kernel_cmdline`] for raw file bytes.
    ///
    /// # Errors
    ///
    /// [`CmdlineError::NotUtf8`] and the errors of
    /// [`KernelCmdline::from_etc_kernel_cmdline`].
    pub fn from_etc_kernel_cmdline_bytes(bytes: &[u8]) -> Result<Self, CmdlineError> {
        let text = std::str::from_utf8(bytes).map_err(|_| CmdlineError::NotUtf8)?;
        Self::from_etc_kernel_cmdline(text)
    }

    /// The command line for one build: this base, then `ruki.uki=<build>`, then `extra` in order
    /// (optional; for example `["rd.shell=0"]`; empty by default).
    ///
    /// # Errors
    ///
    /// [`CmdlineError::BuildTokenPresent`] if this command line already has a build token;
    /// [`CmdlineError::InvalidExtra`] if an extra is not exactly one argument or is a build
    /// token; [`CmdlineError::Forbidden`]; [`CmdlineError::TooLong`].
    pub fn with_build(&self, build: &BuildId, extra: &[&str]) -> Result<Self, CmdlineError> {
        for token in self.tokens() {
            check_token_allowed(token)?;
        }
        let mut text = format!("{} {BUILD_TOKEN_KEY}={build}", self.text);
        for e in extra {
            let parsed = tokenize(e)?;
            if parsed.as_slice() != [*e] || token_key(e) == BUILD_TOKEN_KEY {
                return Err(CmdlineError::InvalidExtra((*e).to_owned()));
            }
            check_token_allowed(e)?;
            text.push(' ');
            text.push_str(e);
        }
        check_len(&text)?;
        Ok(Self { text })
    }

    /// The normalised command line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The arguments. Never fails, because the text was validated at construction.
    #[must_use]
    pub fn tokens(&self) -> Vec<&str> {
        tokenize(&self.text).unwrap_or_default()
    }
}

fn check_len(text: &str) -> Result<(), CmdlineError> {
    if text.len() > MAX_CMDLINE_LEN {
        return Err(CmdlineError::TooLong {
            len: text.len(),
            max: MAX_CMDLINE_LEN,
        });
    }
    Ok(())
}

fn check_token_allowed(token: &str) -> Result<(), CmdlineError> {
    let key = token_key(token);
    if key == BUILD_TOKEN_KEY {
        return Err(CmdlineError::BuildTokenPresent);
    }
    if FORBIDDEN_KEYS.contains(&key) {
        return Err(CmdlineError::Forbidden {
            key: key.to_owned(),
        });
    }
    Ok(())
}

impl fmt::Display for KernelCmdline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for KernelCmdline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelCmdline({:?})", self.text)
    }
}

/// The byte dracut writes before the command line in a UKI `.cmdline` section.
pub const DRACUT_CMDLINE_PREFIX: &[u8] = b" ";

/// The bytes dracut writes after the command line in a UKI `.cmdline` section: a space, then a
/// NUL terminator.
pub const DRACUT_CMDLINE_SUFFIX: &[u8] = b" \0";

/// The exact `.cmdline` section contents that dracut produces for `cmdline`:
/// [`DRACUT_CMDLINE_PREFIX`] + the command-line bytes + [`DRACUT_CMDLINE_SUFFIX`].
///
/// The framing comes from dracut itself:
/// - `kernel_cmdline+=" ${kernel_cmdline_l[*]} "` adds the two spaces;
/// - `echo -ne "\x00"` adds the NUL.
///
/// This was observed with Fedora's dracut 108-8 and found in the upstream source of 107, 108 and
/// 111. It is undocumented dracut behaviour, so any other layout is rejected rather than
/// tolerated.
///
/// A [`KernelCmdline`] never starts or ends with whitespace and never contains a NUL. So there
/// is exactly one way to split the section into framing and command line.
#[must_use]
pub fn dracut_cmdline_section(cmdline: &KernelCmdline) -> Vec<u8> {
    let text = cmdline.as_str().as_bytes();
    let mut out = Vec::with_capacity(
        DRACUT_CMDLINE_PREFIX
            .len()
            .saturating_add(text.len())
            .saturating_add(DRACUT_CMDLINE_SUFFIX.len()),
    );
    out.extend_from_slice(DRACUT_CMDLINE_PREFIX);
    out.extend_from_slice(text);
    out.extend_from_slice(DRACUT_CMDLINE_SUFFIX);
    out
}

/// A `.cmdline` section is not exactly [`dracut_cmdline_section`] of the expected command line.
///
/// The section contents are not repeated here, because they can contain disk identifiers. Only
/// lengths and the first differing offset are reported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    ".cmdline section is not exactly \" \" + the expected command line + \" \\0\": expected {expected_len} bytes, found {found_len}{}",
    match .first_difference {
        Some(at) => format!(", first difference at byte {at}"),
        None => String::from(", one is a prefix of the other"),
    }
)]
pub struct CmdlineFramingMismatch {
    /// Length of the expected section contents (command line + 3).
    pub expected_len: usize,
    /// Length of the section contents found (bounded by `VirtualSize`).
    pub found_len: usize,
    /// Offset of the first differing byte, or `None` if one is a prefix of the other.
    pub first_difference: Option<usize>,
}

/// Checks that `section` (the `.cmdline` contents, bounded by `VirtualSize`) is **exactly**
/// [`dracut_cmdline_section`]`(expected)`: a single byte-for-byte equality.
///
/// There is no trimming, no whitespace normalisation, no token comparison and no alternative
/// framing.
///
/// # Errors
///
/// [`CmdlineFramingMismatch`] for any other contents.
pub fn check_dracut_cmdline_section(
    section: &[u8],
    expected: &KernelCmdline,
) -> Result<(), CmdlineFramingMismatch> {
    let want = dracut_cmdline_section(expected);
    if section == want.as_slice() {
        return Ok(());
    }
    Err(CmdlineFramingMismatch {
        expected_len: want.len(),
        found_len: section.len(),
        first_difference: section.iter().zip(&want).position(|(a, b)| a != b),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn id() -> BuildId {
        "0123456789abcdef0123456789abcdef".parse().unwrap()
    }

    #[test]
    fn tokenize_respects_quotes_and_whitespace() {
        assert_eq!(
            tokenize("  root=UUID=x\tro  foo=\"a b\"\nquiet ").unwrap(),
            ["root=UUID=x", "ro", "foo=\"a b\"", "quiet"]
        );
        assert_eq!(tokenize("\"a b\" c").unwrap(), ["\"a b\"", "c"]);
        assert!(tokenize("   \n").unwrap().is_empty());
    }

    #[test]
    fn tokenize_rejects_unterminated_quotes_and_control_characters() {
        assert_eq!(
            tokenize("ro foo=\"a b"),
            Err(CmdlineError::UnterminatedQuote { pos: 7 })
        );
        assert_eq!(
            tokenize("ro\0quiet"),
            Err(CmdlineError::ControlChar { ch: '\0', pos: 2 })
        );
        assert_eq!(
            tokenize("ro\x1bquiet"),
            Err(CmdlineError::ControlChar { ch: '\x1b', pos: 2 })
        );
    }

    #[test]
    fn keys_and_values() {
        assert_eq!(token_key("root=UUID=x"), "root");
        assert_eq!(token_value("root=UUID=x"), Some("UUID=x"));
        assert_eq!(token_key("quiet"), "quiet");
        assert_eq!(token_value("quiet"), None);
        assert_eq!(token_key("\"ruki.uki=abc\""), "ruki.uki");
        assert_eq!(token_value("\"ruki.uki=abc\""), Some("abc"));
        assert_eq!(token_value("foo=\"a b\""), Some("a b"));
    }

    #[test]
    fn etc_kernel_cmdline_is_normalised() {
        let c = KernelCmdline::from_etc_kernel_cmdline("root=UUID=x ro\n  rhgb quiet\n").unwrap();
        assert_eq!(c.as_str(), "root=UUID=x ro rhgb quiet");
        assert_eq!(c.tokens(), ["root=UUID=x", "ro", "rhgb", "quiet"]);
    }

    #[test]
    fn etc_kernel_cmdline_rejections() {
        assert_eq!(
            KernelCmdline::from_etc_kernel_cmdline(" \n"),
            Err(CmdlineError::Empty)
        );
        for (input, key) in [
            ("ro initrd=/x", "initrd"),
            ("BOOT_IMAGE=(hd0)/vmlinuz ro", "BOOT_IMAGE"),
            ("ro \"initrd=/x y\"", "initrd"),
        ] {
            assert_eq!(
                KernelCmdline::from_etc_kernel_cmdline(input),
                Err(CmdlineError::Forbidden { key: key.into() }),
                "{input:?}"
            );
        }
        assert_eq!(
            KernelCmdline::from_etc_kernel_cmdline("ro ruki.uki=abc"),
            Err(CmdlineError::BuildTokenPresent)
        );
        assert_eq!(
            KernelCmdline::from_etc_kernel_cmdline_bytes(b"ro \xff"),
            Err(CmdlineError::NotUtf8)
        );
        // Keys are case-sensitive and must match exactly.
        assert!(KernelCmdline::from_etc_kernel_cmdline("ro rd.initrd=1 ruki.ukix=1").is_ok());
    }

    #[test]
    fn with_build_appends_exactly_one_token_then_extras() {
        let base = KernelCmdline::from_etc_kernel_cmdline("root=UUID=x ro quiet").unwrap();
        let c = base.with_build(&id(), &["rd.shell=0"]).unwrap();
        assert_eq!(
            c.as_str(),
            "root=UUID=x ro quiet ruki.uki=0123456789abcdef0123456789abcdef rd.shell=0"
        );
        assert_eq!(
            build_token_values(c.as_str()).unwrap(),
            ["0123456789abcdef0123456789abcdef"]
        );
    }

    #[test]
    fn with_build_rejects_token_duplication() {
        let base = KernelCmdline::from_etc_kernel_cmdline("ro").unwrap();
        let once = base.with_build(&id(), &[]).unwrap();
        // Building again on top of an already-tokenised line would duplicate the token.
        assert_eq!(
            once.with_build(&id(), &[]),
            Err(CmdlineError::BuildTokenPresent)
        );
        // A build token smuggled in as an extra.
        assert_eq!(
            base.with_build(&id(), &["ruki.uki=ffffffffffffffffffffffffffffffff"]),
            Err(CmdlineError::InvalidExtra(
                "ruki.uki=ffffffffffffffffffffffffffffffff".into()
            ))
        );
        // A plain parse() base that already carries a token is refused by with_build too.
        let sneaky = KernelCmdline::parse("ro ruki.uki=1").unwrap();
        assert_eq!(
            sneaky.with_build(&id(), &[]),
            Err(CmdlineError::BuildTokenPresent)
        );
    }

    #[test]
    fn with_build_rejects_bad_extras() {
        let base = KernelCmdline::from_etc_kernel_cmdline("ro").unwrap();
        for bad in ["", "a b", "rd.shell=0 quiet", "\"open"] {
            assert!(base.with_build(&id(), &[bad]).is_err(), "{bad:?}");
        }
        assert_eq!(
            base.with_build(&id(), &["initrd=/boot/x"]),
            Err(CmdlineError::Forbidden {
                key: "initrd".into()
            })
        );
    }

    #[test]
    fn length_limit_includes_the_build_token() {
        let long = format!("x={}", "a".repeat(MAX_CMDLINE_LEN - 2));
        assert_eq!(
            KernelCmdline::parse(&long).unwrap().as_str().len(),
            MAX_CMDLINE_LEN
        );
        assert!(matches!(
            KernelCmdline::parse(&format!("{long}a")),
            Err(CmdlineError::TooLong {
                len: 2048,
                max: 2047
            })
        ));
        // " ruki.uki=" + 32 hex digits adds 42 bytes: a 2005-byte base fits exactly, 2006 does not.
        let fits = KernelCmdline::parse(&format!("x={}", "a".repeat(2003))).unwrap();
        assert_eq!(
            fits.with_build(&id(), &[]).unwrap().as_str().len(),
            MAX_CMDLINE_LEN
        );
        let base = KernelCmdline::parse(&format!("x={}", "a".repeat(2004))).unwrap();
        assert_eq!(
            base.with_build(&id(), &[]),
            Err(CmdlineError::TooLong {
                len: 2048,
                max: 2047
            })
        );
    }

    #[test]
    fn build_token_values_finds_all_occurrences() {
        assert_eq!(
            build_token_values("ro ruki.uki=a x ruki.uki=b").unwrap(),
            ["a", "b"]
        );
        assert_eq!(build_token_values("ro ruki.uki").unwrap(), [""]);
        assert!(build_token_values("ro").unwrap().is_empty());
    }

    proptest! {
        #[test]
        fn normalised_output_reparses_to_the_same_tokens(s in "[ a-z=\"\t\n.]{0,60}") {
            if let Ok(c) = KernelCmdline::parse(&s) {
                let again = KernelCmdline::parse(c.as_str()).unwrap();
                prop_assert_eq!(again.tokens(), c.tokens());
                prop_assert_eq!(c.tokens(), tokenize(&s).unwrap());
            }
        }

        #[test]
        fn with_build_always_yields_exactly_one_matching_token(
            s in "[a-z]{1,8}(=[a-z0-9]{0,8})?( [a-z]{1,8}(=[a-z0-9]{0,8})?){0,6}",
            bytes in proptest::array::uniform16(1_u8..)
        ) {
            let build = BuildId::from_entropy(&mut bytes.as_slice()).unwrap();
            // The generator can produce a forbidden key such as `initrd`; skip those inputs.
            let Ok(base) = KernelCmdline::from_etc_kernel_cmdline(&s) else { return Ok(()) };
            let c = base.with_build(&build, &[]).unwrap();
            let values = build_token_values(c.as_str()).unwrap();
            prop_assert_eq!(values, vec![build.to_string()]);
        }
    }
}
