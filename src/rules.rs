use crate::{
    http::Message,
    model::{ReplaceRule, RuleTarget},
};
use anyhow::Result;

/// Apply the enabled rules in order and report whether the resulting message changed.
pub fn apply(msg: &mut Message, rules: &[ReplaceRule], response: bool) -> Result<bool> {
    let mut original_headers = None;
    let mut original_body = None;
    for r in rules.iter().filter(|r| r.enabled) {
        let header = matches!(
            r.target,
            RuleTarget::RequestHeader | RuleTarget::ResponseHeader
        );
        if response
            != matches!(
                r.target,
                RuleTarget::ResponseHeader | RuleTarget::ResponseBody
            )
        {
            continue;
        }
        if header {
            if r.pattern.is_empty() {
                if !r.replacement.is_empty() {
                    let header = parse_header(&r.replacement)?;
                    original_headers.get_or_insert_with(|| msg.headers.clone());
                    msg.headers.push(header);
                }
                continue;
            }
            let mut out = Vec::new();
            for (k, v) in &msg.headers {
                let original = format!("{k}: {v}");
                let value = replace(original.as_bytes(), r)?;
                if !value.is_empty() {
                    out.push(parse_header(std::str::from_utf8(&value)?)?);
                }
            }
            if out != msg.headers {
                original_headers.get_or_insert(std::mem::replace(&mut msg.headers, out));
            }
        } else {
            let body = replace(&msg.body, r)?;
            if body != msg.body {
                original_body.get_or_insert(std::mem::replace(&mut msg.body, body));
            }
        }
    }
    if let Some(original_body) = original_body {
        if msg.body != original_body {
            msg.normalize_length();
            return Ok(true);
        }
        original_headers.get_or_insert_with(|| msg.headers.clone());
        msg.normalize_length();
    }
    Ok(original_headers.is_some_and(|headers| msg.headers != headers))
}
fn parse_header(value: &str) -> Result<(String, String)> {
    anyhow::ensure!(
        !value.contains(['\r', '\n', '\0']),
        "Replacement header must contain one line"
    );
    let (k, v) = value
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("Replacement header needs a colon"))?;
    anyhow::ensure!(
        !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)),
        "Invalid replacement header name"
    );
    Ok((k.into(), v.trim().into()))
}
fn replace(bytes: &[u8], r: &ReplaceRule) -> Result<Vec<u8>> {
    if r.regex {
        Ok(regex::bytes::RegexBuilder::new(&r.pattern)
            .dot_matches_new_line(true)
            .build()?
            .replace_all(bytes, r.replacement.as_bytes())
            .into_owned())
    } else {
        if r.pattern.is_empty() {
            return Ok(bytes.to_vec());
        }
        let pat = r.pattern.as_bytes();
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at..].starts_with(pat) {
                out.extend_from_slice(r.replacement.as_bytes());
                at += pat.len();
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        Ok(out)
    }
}
