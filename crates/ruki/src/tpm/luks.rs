//! LUKS2 header metadata as `cryptsetup luksDump --dump-json-metadata` prints it.
//!
//! The header is the **source of truth** for unlock methods: Ruki's ledger
//! records what Ruki did and proved, but every decision re-reads the header. Only the structure
//! is used: keyslot ids and types, token types and their keyslots, and the PCR list of
//! `systemd-tpm2` tokens. No salt, digest or sealed blob is kept.

use std::collections::BTreeMap;

use super::jsonin::{self, Value};

/// Token type written by `systemd-cryptenroll --tpm2-device=…`.
pub(crate) const TOKEN_TPM2: &str = "systemd-tpm2";
/// Token type written by `systemd-cryptenroll --recovery-key`.
pub(crate) const TOKEN_RECOVERY: &str = "systemd-recovery";

/// One LUKS2 token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) id: u32,
    /// `systemd-tpm2`, `systemd-recovery`, `systemd-fido2`, …
    pub(crate) kind: String,
    pub(crate) keyslots: Vec<u32>,
    /// `systemd-tpm2`: the literal PCR binding (`tpm2-pcrs`).
    pub(crate) tpm2_pcrs: Vec<u32>,
    /// `systemd-tpm2`: the signed-policy PCRs (`tpm2_pubkey_pcrs`); Ruki never enrolls these.
    pub(crate) tpm2_pubkey_pcrs: Vec<u32>,
    /// `systemd-tpm2`: a PIN is required (`tpm2-pin`).
    pub(crate) tpm2_pin: bool,
    /// `systemd-tpm2`: a pcrlock policy (`tpm2_pcrlock`); Ruki never enrolls these.
    pub(crate) tpm2_pcrlock: bool,
    /// `systemd-tpm2`: the PCR bank (`tpm2-pcr-bank`).
    pub(crate) tpm2_bank: Option<String>,
}

/// The parts of a LUKS2 header Ruki uses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Metadata {
    /// Keyslot id → keyslot type (`luks2`, …).
    pub(crate) keyslots: BTreeMap<u32, String>,
    pub(crate) tokens: Vec<Token>,
}

fn u32_list(v: Option<&Value>) -> Result<Vec<u32>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or("expected an array")?
            .iter()
            .map(|x| x.as_u32().ok_or_else(|| "expected an integer".to_owned()))
            .collect(),
    }
}

/// Parses `luksDump --dump-json-metadata` output.
///
/// # Errors
///
/// The text is not a LUKS2 JSON header, or a keyslot/token is malformed.
pub(crate) fn parse(text: &str) -> Result<Metadata, String> {
    let root = jsonin::parse(text)?;
    let keyslots_obj = root
        .get("keyslots")
        .and_then(Value::as_object)
        .ok_or("no keyslots object (not LUKS2 JSON metadata)")?;
    let mut keyslots = BTreeMap::new();
    for (id, slot) in keyslots_obj {
        let id = Value::Str(id.clone())
            .as_u32()
            .ok_or_else(|| format!("invalid keyslot id {id:?}"))?;
        let kind = slot
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("keyslot {id} has no type"))?;
        keyslots.insert(id, kind.to_owned());
    }
    let mut tokens = Vec::new();
    for (id, tok) in root
        .get("tokens")
        .and_then(Value::as_object)
        .ok_or("no tokens object")?
    {
        let id = Value::Str(id.clone())
            .as_u32()
            .ok_or_else(|| format!("invalid token id {id:?}"))?;
        let ctx = |e: String| format!("token {id}: {e}");
        let kind = tok
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| ctx("no type".into()))?
            .to_owned();
        let token = Token {
            id,
            keyslots: u32_list(tok.get("keyslots")).map_err(ctx)?,
            tpm2_pcrs: u32_list(tok.get("tpm2-pcrs")).map_err(ctx)?,
            tpm2_pubkey_pcrs: u32_list(tok.get("tpm2_pubkey_pcrs")).map_err(ctx)?,
            tpm2_pin: tok
                .get("tpm2-pin")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            tpm2_pcrlock: tok
                .get("tpm2_pcrlock")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            tpm2_bank: tok
                .get("tpm2-pcr-bank")
                .and_then(Value::as_str)
                .map(str::to_owned),
            kind,
        };
        if let Some(s) = token.keyslots.iter().find(|s| !keyslots.contains_key(s)) {
            return Err(format!("token {id} references missing keyslot {s}"));
        }
        tokens.push(token);
    }
    Ok(Metadata { keyslots, tokens })
}

impl Metadata {
    /// Tokens of one type.
    pub(crate) fn tokens_of<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Token> + 'a {
        self.tokens.iter().filter(move |t| t.kind == kind)
    }

    /// The token that references `slot`, if any.
    pub(crate) fn token_for_slot(&self, slot: u32) -> Option<&Token> {
        self.tokens.iter().find(|t| t.keyslots.contains(&slot))
    }

    /// Keyslots that are not TPM-bound: plain passphrases and recovery keys. Unlocking with
    /// any of them needs no TPM.
    pub(crate) fn tpm_independent_slots(&self) -> Vec<u32> {
        self.keyslots
            .keys()
            .copied()
            .filter(|s| {
                self.token_for_slot(*s)
                    .is_none_or(|t| t.kind == TOKEN_RECOVERY)
            })
            .collect()
    }
}

/// The slots in `after` that were not in `before`.
pub(crate) fn new_slots(before: &Metadata, after: &Metadata) -> Vec<u32> {
    after
        .keyslots
        .keys()
        .copied()
        .filter(|s| !before.keyslots.contains_key(s))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A LUKS2 metadata document with the given keyslots and tokens (JSON fragments).
    pub(crate) fn meta_json(slots: &[u32], tokens: &[(u32, &str)]) -> String {
        let ks: Vec<String> = slots
            .iter()
            .map(|s| format!("\"{s}\":{{\"type\":\"luks2\",\"key_size\":64}}"))
            .collect();
        let ts: Vec<String> = tokens
            .iter()
            .map(|(id, body)| format!("\"{id}\":{body}"))
            .collect();
        format!(
            "{{\"keyslots\":{{{}}},\"tokens\":{{{}}},\"segments\":{{}},\"digests\":{{}},\"config\":{{}}}}",
            ks.join(","),
            ts.join(",")
        )
    }

    pub(crate) fn tpm_token(slot: u32, pcrs: &str, pin: bool) -> String {
        format!(
            "{{\"type\":\"systemd-tpm2\",\"keyslots\":[\"{slot}\"],\"tpm2-blob\":\"AA==\",\"tpm2-pcrs\":[{pcrs}],\"tpm2-pcr-bank\":\"sha256\",\"tpm2-pin\":{pin}}}"
        )
    }

    pub(crate) fn recovery_token(slot: u32) -> String {
        format!("{{\"type\":\"systemd-recovery\",\"keyslots\":[\"{slot}\"]}}")
    }

    #[test]
    fn parses_slots_and_tokens() {
        let t = tpm_token(2, "7,15", false);
        let r = recovery_token(1);
        let m = parse(&meta_json(&[0, 1, 2], &[(0, &r), (1, &t)])).unwrap_or_default();
        assert_eq!(m.keyslots.len(), 3);
        let tpm: Vec<&Token> = m.tokens_of(TOKEN_TPM2).collect();
        assert_eq!(tpm.len(), 1);
        assert_eq!(tpm.first().map(|t| t.tpm2_pcrs.clone()), Some(vec![7, 15]));
        assert_eq!(m.tpm_independent_slots(), vec![0, 1]);
    }

    #[test]
    fn the_fedora_installer_header_has_one_plain_slot() {
        let m = parse(&meta_json(&[0], &[])).unwrap_or_default();
        assert!(m.tokens.is_empty());
    }

    #[test]
    fn rejects_inconsistent_metadata() {
        assert!(parse("{}").is_err());
        assert!(parse(&meta_json(&[0], &[(0, &recovery_token(5))])).is_err());
        assert!(parse(&meta_json(&[0], &[(0, "{\"keyslots\":[\"0\"]}")])).is_err());
    }

    #[test]
    fn new_slots_are_the_difference() {
        let a = parse(&meta_json(&[0], &[])).unwrap_or_default();
        let b = parse(&meta_json(&[0, 1], &[(0, &recovery_token(1))])).unwrap_or_default();
        assert_eq!(new_slots(&a, &b), vec![1]);
        assert!(new_slots(&b, &a).is_empty());
    }
}
