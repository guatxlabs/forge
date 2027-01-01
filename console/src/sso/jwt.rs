// SPDX-License-Identifier: AGPL-3.0-or-later
//! `sso::jwt` — reading of an OIDC ID token, limited to what Forge accepts: a compact JWS signed in RS256.
//!
//! Every cryptographic operation stays in `ring` (already linked by `rustls`): this file only splits the
//! token, reads two JSON objects and compares claims. It knows ONE algorithm, so a token cannot choose
//! another one, and it has no "decode without verifying" entry point. Everything not recognised is refused.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::de::{Deserializer as _, Error as _, MapAccess, Visitor};
use serde_json::{Map, Value};

/// Clock skew tolerated on `exp` and `nbf`, in seconds.
const LEEWAY: u64 = 60;

/// A token split into its parts, its header already checked. NOTHING in it is trusted before `verify`.
pub(super) struct Unverified<'a> {
    signed: &'a str, // `header.payload`, the exact bytes the signature covers
    payload: &'a str,
    signature: &'a str,
    pub(super) kid: Option<String>,
}

/// Split the token and check its header. Refuses every `alg` but RS256 (so `none` and the HMAC family
/// too), and any `crit`/`b64` header: an extension this code does not implement must not be ignored
/// (RFC 7515, 4.1.11).
pub(super) fn parse(token: &str) -> Result<Unverified<'_>, String> {
    let (signed, signature) = token.rsplit_once('.').ok_or("bad token: three parts expected")?;
    let (header, payload) = signed.split_once('.').ok_or("bad token: three parts expected")?;
    if payload.contains('.') {
        return Err("bad token: three parts expected".to_string());
    }
    let header = json_part(header).map_err(|e| format!("bad token header: {e}"))?;
    match header.get("alg").and_then(Value::as_str) {
        Some("RS256") => {}
        other => return Err(format!("unsupported signing alg {other:?} (RS256 required)")),
    }
    if header.contains_key("crit") || header.contains_key("b64") {
        return Err("bad token header: unsupported extension (crit/b64)".to_string());
    }
    let kid = match header.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        // Not "no kid": that would silently select the only published key.
        Some(_) => return Err("bad token header: kid is not a string".to_string()),
    };
    Ok(Unverified { signed, payload, signature, kid })
}

impl Unverified<'_> {
    /// Verify the signature with the RSA key `(n, e)` (base64url, as a JWKS publishes them), THEN read the
    /// claims and check `iss`, `aud`, `exp` (all three mandatory, OIDC Core 3.1.3.7) and `nbf` if present.
    /// Keys under 2048 bits are refused (RFC 7518, 3.3).
    pub(super) fn verify(&self, n: &str, e: &str, issuer: &str, client_id: &str, now: u64) -> Result<Map<String, Value>, String> {
        let signature = b64(self.signature).map_err(|e| format!("bad token signature: {e}"))?;
        let (n, e) = (key_part(n)?, key_part(e)?);
        RsaPublicKeyComponents { n: &n, e: &e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, self.signed.as_bytes(), &signature)
            .map_err(|_| "token rejected: invalid signature".to_string())?;

        let claims = json_part(self.payload).map_err(|e| format!("token rejected: bad claims: {e}"))?;
        check_claims(&claims, issuer, client_id, now).map_err(|e| format!("token rejected: {e}"))?;
        Ok(claims)
    }
}

fn check_claims(claims: &Map<String, Value>, issuer: &str, client_id: &str, now: u64) -> Result<(), String> {
    let iss = claims.get("iss").ok_or("missing claim iss")?;
    if iss.as_str() != Some(issuer) {
        return Err("iss is not the configured issuer".to_string());
    }
    let aud = claims.get("aud").ok_or("missing claim aud")?;
    let for_us = match aud {
        Value::String(s) => s == client_id,
        Value::Array(list) => list.iter().all(Value::is_string) && list.iter().any(|a| a.as_str() == Some(client_id)),
        _ => false,
    };
    if !for_us {
        return Err("aud does not contain the configured client_id".to_string());
    }
    let exp = timestamp(claims.get("exp").ok_or("missing claim exp")?).ok_or("exp is not a date")?;
    if exp < now.saturating_sub(LEEWAY) {
        return Err("expired (exp)".to_string());
    }
    if let Some(nbf) = claims.get("nbf") {
        if timestamp(nbf).ok_or("nbf is not a date")? > now.saturating_add(LEEWAY) {
            return Err("not valid yet (nbf)".to_string());
        }
    }
    Ok(())
}

/// A JSON number of seconds, whole or not (RFC 7519 allows both), never negative.
fn timestamp(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().filter(|f| *f >= 0.0 && *f < u64::MAX as f64).map(|f| f.round() as u64))
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

/// Some IdPs publish `n` with a leading zero byte; `ring` refuses it, and it does not change the number.
fn key_part(s: &str) -> Result<Vec<u8>, String> {
    let bytes = b64(s).map_err(|e| format!("bad JWKS key: {e}"))?;
    let start = bytes.iter().position(|b| *b != 0).ok_or("bad JWKS key: zero")?;
    Ok(bytes[start..].to_vec())
}

/// Decode one base64url JSON object. A repeated name is an error: two readers could otherwise retain two
/// different values of the same claim.
fn json_part(part: &str) -> Result<Map<String, Value>, String> {
    struct UniqueNames;
    impl<'de> Visitor<'de> for UniqueNames {
        type Value = Map<String, Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut out = Map::new();
            while let Some((name, value)) = access.next_entry::<String, Value>()? {
                if out.contains_key(&name) {
                    return Err(A::Error::custom(format!("name repeated: {name}")));
                }
                out.insert(name, value);
            }
            Ok(out)
        }
    }
    let bytes = b64(part)?;
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let out = de.deserialize_map(UniqueNames).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(out)
}
