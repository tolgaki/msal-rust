//! Cryptographic utilities for OAuth 2.0 and OpenID Connect.
//!
//! Provides PKCE code challenge generation, nonce/correlation-ID helpers,
//! and a lightweight JWT payload decoder.

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::Result;

/// PKCE (Proof Key for Code Exchange) parameters.
///
/// Used with the authorization code flow to prevent authorization code
/// interception attacks. See [RFC 7636](https://tools.ietf.org/html/rfc7636).
///
/// ```
/// use msal::crypto::PkceParams;
///
/// let pkce = PkceParams::generate();
/// assert!(!pkce.verifier.is_empty());
/// assert!(!pkce.challenge.is_empty());
/// assert_eq!(pkce.challenge_method, "S256");
/// ```
#[derive(Debug, Clone)]
pub struct PkceParams {
    /// The code verifier (high-entropy random string).
    pub verifier: String,
    /// The code challenge (base64url-encoded SHA-256 of the verifier).
    pub challenge: String,
    /// The challenge method (always `"S256"`).
    pub challenge_method: &'static str,
    /// Authorization nonce. Copy it to `AuthorizationCodeRequest::nonce`.
    pub nonce: String,
}

impl PkceParams {
    /// Generate a new PKCE verifier and S256 challenge.
    pub fn generate() -> Self {
        let verifier = generate_random_string(43);
        let challenge = base64_url_encode_sha256(verifier.as_bytes());
        PkceParams {
            verifier,
            challenge,
            challenge_method: "S256",
            nonce: generate_nonce(),
        }
    }
}

/// Generate a UUID v4 nonce for use in OpenID Connect requests.
pub fn generate_nonce() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Generate a UUID v4 correlation ID for request tracing.
pub fn generate_correlation_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Generate a random string of the given length from the unreserved character set.
fn generate_random_string(len: usize) -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Compute SHA-256 and return the base64url-encoded (no padding) result.
fn base64_url_encode_sha256(input: &[u8]) -> String {
    let hash = Sha256::digest(input);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash)
}

/// Decode a JWT payload without signature verification.
///
/// This function is only a decoder, not an authenticator. Its input has no
/// trusted provenance and its output must never establish identity by itself.
/// Acquisition methods separately check direct endpoint/native provenance and
/// flow-appropriate audience, issuer, time, nonce and account consistency.
pub fn decode_jwt_payload(token: &str) -> Result<serde_json::Value> {
    let [_, payload, _] = jwt_segments(token)?;
    serde_json::from_slice(&decode_jwt_segment(payload)?).map_err(Into::into)
}

/// Decode a JWT header (JOSE header) as a JSON object, without verification.
pub(crate) fn decode_jwt_header(token: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
    let [header, _, _] = jwt_segments(token)?;
    match serde_json::from_slice(&decode_jwt_segment(header)?) {
        Ok(serde_json::Value::Object(header)) => Ok(header),
        Ok(_) => Err(crate::error::MsalError::InvalidToken(
            "JWT header must be a JSON object".into(),
        )),
        Err(e) => Err(crate::error::MsalError::InvalidToken(format!(
            "invalid JWT header JSON: {e}"
        ))),
    }
}

/// Split a compact JWS into its header, payload and signature segments.
pub(crate) fn jwt_segments(token: &str) -> Result<[&str; 3]> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(header), Some(payload), Some(signature), None) => Ok([header, payload, signature]),
        _ => Err(crate::error::MsalError::InvalidToken(
            "JWT must have 3 parts".into(),
        )),
    }
}

fn decode_jwt_segment(segment: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| crate::error::MsalError::InvalidToken(format!("invalid JWT base64: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_generates_valid_params() {
        let pkce = PkceParams::generate();
        assert_eq!(pkce.verifier.len(), 43);
        assert_eq!(pkce.challenge_method, "S256");
        // Challenge should be a valid base64url string.
        assert!(!pkce.challenge.is_empty());
        assert!(!pkce.challenge.contains('+'));
        assert!(!pkce.challenge.contains('/'));
    }

    #[test]
    fn nonce_is_uuid() {
        let nonce = generate_nonce();
        assert_eq!(nonce.len(), 36); // UUID v4 with hyphens.
    }

    #[test]
    fn decode_jwt_payload_valid() {
        // Build a minimal JWT: header.payload.signature
        let payload = serde_json::json!({"sub": "user123", "name": "Test"});
        let encoded_payload =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let token = format!("eyJhbGciOiJSUzI1NiJ9.{encoded_payload}.fakesig");

        let claims = decode_jwt_payload(&token).unwrap();
        assert_eq!(claims["sub"], "user123");
        assert_eq!(claims["name"], "Test");
    }

    #[test]
    fn decode_jwt_payload_invalid_parts() {
        let result = decode_jwt_payload("not.a-jwt");
        assert!(result.is_err());
    }
}
