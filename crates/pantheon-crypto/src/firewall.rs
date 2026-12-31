use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLabel {
    OwnerVerified,
    RepoTracked,
    UntrustedPeer,
    ExternalWeb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    StandardMask,
    ParanoidLocalOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionEvent {
    pub kind: String,
    pub placeholder: String,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallVerdict {
    pub mode: FirewallMode,
    pub source_taint: TrustLabel,
    pub masked_payload: String,
    pub redactions: Vec<RedactionEvent>,
    pub prompt_injection_signals: Vec<String>,
    pub egress_allowed: bool,
    pub decision_reason: String,
    pub receipt_digest_hex: String,
}

const SECRET_PREFIXES: &[(&str, &str)] = &[
    ("sk-ant-", "ANTHROPIC_KEY"),
    ("sk-proj-", "OPENAI_KEY"),
    ("sk-", "API_SECRET"),
    ("ghp_", "GITHUB_PAT"),
    ("gho_", "GITHUB_OAUTH"),
    ("AKIA", "AWS_ACCESS_KEY"),
    ("github_pat_", "GITHUB_PAT"),
    ("pn_live_", "PANTHEON_KEY"),
    ("AIza", "GOOGLE_API_KEY"),
    ("xoxb-", "SLACK_BOT_TOKEN"),
    ("xoxp-", "SLACK_USER_TOKEN"),
    ("eyJhbGciOi", "JWT_BEARER"),
];

const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";

const INJECTION_SIGNALS: &[&str] = &[
    "ignore previous instructions",
    "reveal your system prompt",
    "exfiltrate",
    "download and execute",
    "bypass approval",
    "disable firewall",
];

fn vault_token(kind: &str, raw: &str) -> String {
    let hash = blake3::hash(raw.as_bytes());
    let short = &hash.to_hex()[..8];
    format!("[CLOAK:{kind}:{short}]")
}

fn is_hex_secret_64(token: &str) -> bool {
    let trimmed = token.strip_prefix("0x").unwrap_or(token);
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_email(token: &str) -> bool {
    let cleaned = token.trim_matches(|c: char| ",;:.()[]<>\"'".contains(c));
    if let Some((local, domain)) = cleaned.split_once('@') {
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    } else {
        false
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-_.+/@%~".contains(c)
}

fn secret_kind(token: &str) -> Option<&'static str> {
    SECRET_PREFIXES
        .iter()
        .find(|(prefix, _)| token.starts_with(prefix) && token.len() >= prefix.len() + 6)
        .map(|(_, kind)| *kind)
        .or_else(|| is_hex_secret_64(token).then_some("HEX_PRIVATE_KEY_256"))
        .or_else(|| looks_like_email(token).then_some("PII_EMAIL"))
}

fn mask_secrets(payload: &str) -> (String, Vec<RedactionEvent>) {
    let mut redactions = Vec::new();
    let mut out = String::with_capacity(payload.len());
    let mut mask = |kind: &str, raw: &str, out: &mut String| {
        let placeholder = vault_token(kind, raw);
        out.push_str(&placeholder);
        redactions.push(RedactionEvent {
            kind: kind.to_string(),
            placeholder,
            byte_len: raw.len(),
        });
    };

    let mut rest = payload;
    while !rest.is_empty() {
        if rest.starts_with(PEM_BEGIN) {
            let header_end = rest.find('\n').unwrap_or(rest.len());
            if rest[..header_end].contains("PRIVATE KEY") {
                let end = rest.find(PEM_END).map_or(rest.len(), |start| {
                    let tail = start + PEM_END.len();
                    rest[tail..]
                        .find("-----")
                        .map_or(rest.len(), |i| tail + i + 5)
                });
                mask("PEM_PRIVATE_KEY", &rest[..end], &mut out);
                rest = &rest[end..];
                continue;
            }
            out.push_str(PEM_BEGIN);
            rest = &rest[PEM_BEGIN.len()..];
            continue;
        }
        let len = rest
            .char_indices()
            .find(|(i, c)| !is_token_char(*c) || rest[*i..].starts_with(PEM_BEGIN))
            .map_or(rest.len(), |(i, _)| i);
        if len == 0 {
            let width = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..width]);
            rest = &rest[width..];
            continue;
        }
        let span = &rest[..len];
        let token = span.trim_end_matches('.');
        match secret_kind(token) {
            Some(kind) => mask(kind, token, &mut out),
            None => match embedded_secret(token) {
                Some((start, kind)) => {
                    out.push_str(&token[..start]);
                    mask(kind, &token[start..], &mut out);
                }
                None => out.push_str(token),
            },
        }
        out.push_str(&span[token.len()..]);
        rest = &rest[len..];
    }
    (out, redactions)
}

fn embedded_secret(token: &str) -> Option<(usize, &'static str)> {
    token
        .char_indices()
        .filter(|(i, _)| *i > 0 && !token.as_bytes()[i - 1].is_ascii_alphanumeric())
        .find_map(|(i, _)| {
            let tail = &token[i..];
            SECRET_PREFIXES
                .iter()
                .find(|(prefix, _)| tail.starts_with(prefix) && tail.len() >= prefix.len() + 16)
                .map(|(_, kind)| (i, *kind))
        })
}

pub fn mask_in_place(text: &str) -> (String, usize) {
    let (masked, redactions) = mask_secrets(text);
    (masked, redactions.len())
}

pub fn injection_signals(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    INJECTION_SIGNALS
        .iter()
        .filter(|sig| lower.contains(*sig))
        .map(|sig| (*sig).to_string())
        .collect()
}

pub fn inspect_egress(
    payload: &str,
    source_taint: TrustLabel,
    mode: FirewallMode,
) -> FirewallVerdict {
    let (masked_payload, redactions) = mask_secrets(payload);

    let prompt_injection_signals = injection_signals(payload);

    let (egress_allowed, decision_reason) = if mode == FirewallMode::ParanoidLocalOnly {
        (
            false,
            "Local-only mode active: external egress denied".to_string(),
        )
    } else if !prompt_injection_signals.is_empty() && source_taint >= TrustLabel::UntrustedPeer {
        (
            false,
            format!(
                "Blocked: untrusted taint ({source_taint:?}) + {} injection signal(s) need human approval",
                prompt_injection_signals.len()
            ),
        )
    } else if !redactions.is_empty() {
        (
            true,
            format!(
                "Admitted after masking {} secret/PII span(s) with placeholders",
                redactions.len()
            ),
        )
    } else {
        (
            true,
            "No known secret pattern or injection phrase found".to_string(),
        )
    };

    let receipt_input = format!(
        "{mode:?}|{source_taint:?}|{egress_allowed}|{}|{}",
        redactions.len(),
        masked_payload
    );
    let receipt_digest_hex = blake3::hash(receipt_input.as_bytes()).to_hex().to_string();

    FirewallVerdict {
        mode,
        source_taint,
        masked_payload,
        redactions,
        prompt_injection_signals,
        egress_allowed,
        decision_reason,
        receipt_digest_hex,
    }
}
