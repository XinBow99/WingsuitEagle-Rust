//! Auth token formats: v3 JWTs, primary tokens and auth keys.

use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::{Error, Result};

/// Decodes standard or URL-safe base64, with or without padding, the way
/// Node's `Buffer.from(s, "base64")` accepts it.
fn lenient_base64(s: &str) -> Option<Vec<u8>> {
	const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
		.with_decode_padding_mode(DecodePaddingMode::Indifferent)
		.with_decode_allow_trailing_bits(true);
	const STD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);
	const URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, CONFIG);
	STD.decode(s).or_else(|_| URL.decode(s)).ok()
}

/// A login credential.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthTokenCredential {
	pub access_token: String,
	pub refresh_token: Option<String>,
	/// Expiry as stored by linejs (seconds since the epoch).
	pub expire: Option<i64>,
}

impl AuthTokenCredential {
	/// Parses what a user pastes as a token:
	///
	/// - a bare token,
	/// - two JWT lines (access token, then refresh token), or
	/// - JSON with `accessToken`/`authToken`, `refreshToken` and `expire`,
	///   also nested under `tokenV3IssueResult`.
	pub fn parse(input: &str) -> Result<Self> {
		let value = input.trim();
		if value.is_empty() {
			return Err(Error::InvalidToken("empty".into()));
		}
		let lines: Vec<&str> = value.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
		if lines.len() >= 2 && is_jwt(lines[0]) && is_jwt(lines[1]) {
			return Ok(Self {
				access_token: lines[0].to_string(),
				refresh_token: Some(lines[1].to_string()),
				expire: None,
			});
		}
		if value.starts_with('{') {
			let parsed: serde_json::Value = serde_json::from_str(value)?;
			let field = |obj: &serde_json::Value, key: &str| {
				obj.get(key)
					.and_then(|v| v.as_str())
					.map(str::trim)
					.filter(|s| !s.is_empty())
					.map(String::from)
			};
			let nested = parsed.get("tokenV3IssueResult");
			let access_token = field(&parsed, "accessToken")
				.or_else(|| field(&parsed, "authToken"))
				.or_else(|| nested.and_then(|n| field(n, "accessToken")))
				.ok_or_else(|| Error::InvalidToken("JSON must contain accessToken".into()))?;
			let refresh_token =
				field(&parsed, "refreshToken").or_else(|| nested.and_then(|n| field(n, "refreshToken")));
			let expire = parsed.get("expire").and_then(serde_json::Value::as_i64);
			return Ok(Self { access_token, refresh_token, expire });
		}
		Ok(Self { access_token: value.to_string(), ..Self::default() })
	}
}

impl From<&str> for AuthTokenCredential {
	/// A bare access token.
	fn from(token: &str) -> Self {
		Self { access_token: token.trim().to_string(), ..Self::default() }
	}
}

/// The token to send in the encrypted gateway's `x-lt` header.
pub fn resolve_line_access_token(token: &str) -> String {
	let value = token.trim();
	let Some((_, payload)) = value.split_once(':') else {
		return value.to_string();
	};
	if is_jwt(payload) {
		return payload.to_string();
	}
	if is_primary_access_token(value) {
		return value.to_string();
	}
	if looks_like_auth_key(value) {
		return create_primary_access_token(value, now_ms());
	}
	value.to_string()
}

/// Whether a token is a modern one the LEGY encrypted gateway expects.
pub fn should_use_legy_encrypted_access(token: &str) -> bool {
	let value = token.trim();
	if is_jwt(value) {
		return true;
	}
	let Some((_, payload)) = value.split_once(':') else {
		return false;
	};
	is_jwt(payload) || is_primary_access_token(value) || looks_like_auth_key(value)
}

pub fn is_jwt(value: &str) -> bool {
	let parts: Vec<&str> = value.split('.').collect();
	if parts.len() != 3 {
		return false;
	}
	let json = |s: &str| -> Option<serde_json::Value> { serde_json::from_slice(&lenient_base64(s)?).ok() };
	let (Some(header), Some(payload)) = (json(parts[0]), json(parts[1])) else {
		return false;
	};
	header.get("alg").is_some_and(serde_json::Value::is_string)
		&& ["ver", "scp", "exp", "iat", "sub", "iss", "aud"]
			.iter()
			.any(|k| payload.get(k).is_some_and(|v| !v.is_null()))
}

pub fn is_primary_access_token(value: &str) -> bool {
	let Some((_, payload)) = value.split_once(':') else {
		return false;
	};
	let first = payload.split('.').next().unwrap_or_default();
	lenient_base64(first).is_some_and(|b| b.starts_with(b"iat:"))
}

/// Derives a primary access token from an auth key (`<mid>:<base64 key>`).
pub fn create_primary_access_token(auth_key: &str, now_ms: u64) -> String {
	let Some((mid, key)) = auth_key.split_once(':') else {
		return auth_key.to_string();
	};
	let key = lenient_base64(key).unwrap_or_default();
	let iat = format!("{}.", STANDARD.encode(format!("iat: {}\n", now_ms / 1000 * 60)));
	let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("HMAC takes any key length");
	mac.update(iat.as_bytes());
	let digest = STANDARD.encode(mac.finalize().into_bytes());
	format!("{mid}:{iat}.{digest}")
}

fn looks_like_auth_key(value: &str) -> bool {
	let Some((mid, payload)) = value.split_once(':') else {
		return false;
	};
	let mut chars = mid.chars();
	let mid_ok = mid.len() == 33
		&& chars.next().is_some_and(|c| c.is_ascii_alphabetic())
		&& chars.all(|c| c.is_ascii_hexdigit());
	mid_ok && lenient_base64(payload).is_some_and(|b| !b.is_empty())
}

fn now_ms() -> u64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
	use base64::engine::general_purpose;

	use super::*;

	fn jwt() -> String {
		let enc = |s: &str| general_purpose::URL_SAFE_NO_PAD.encode(s);
		format!("{}.{}.sig", enc(r#"{"alg":"HS256"}"#), enc(r#"{"exp":1,"ver":"3.1"}"#))
	}

	#[test]
	fn parses_inputs() {
		let j = jwt();
		assert_eq!(AuthTokenCredential::parse(" tok ").unwrap().access_token, "tok");
		let two = AuthTokenCredential::parse(&format!("{j}\n{j}\n")).unwrap();
		assert_eq!(two.refresh_token.as_deref(), Some(j.as_str()));
		let json = AuthTokenCredential::parse(
			r#"{"tokenV3IssueResult":{"accessToken":"a","refreshToken":"r"},"expire":5}"#,
		)
		.unwrap();
		assert_eq!(
			json,
			AuthTokenCredential {
				access_token: "a".into(),
				refresh_token: Some("r".into()),
				expire: Some(5)
			}
		);
		assert!(AuthTokenCredential::parse(r#"{"x":1}"#).is_err());
	}

	#[test]
	fn classifies_tokens() {
		let j = jwt();
		assert!(is_jwt(&j));
		assert!(!is_jwt("a.b.c"));
		assert!(should_use_legy_encrypted_access(&j));
		assert!(should_use_legy_encrypted_access(&format!("u1:{j}")));
		assert_eq!(resolve_line_access_token(&format!("u1:{j}")), j);
		assert!(!should_use_legy_encrypted_access("legacyopaquetoken"));

		let auth_key = format!("u{}:{}", "0".repeat(32), STANDARD.encode(b"secret"));
		assert!(should_use_legy_encrypted_access(&auth_key));
		let primary = create_primary_access_token(&auth_key, 1_700_000_000_000);
		assert!(is_primary_access_token(&primary));
		assert_eq!(resolve_line_access_token(&primary), primary);
	}

	#[test]
	fn primary_token_matches_linejs() {
		// linejs: createPrimaryAccessToken("u000...0:" + base64("secret"), 1700000000000)
		let auth_key = format!("u{}:{}", "0".repeat(32), STANDARD.encode(b"secret"));
		assert_eq!(
			create_primary_access_token(&auth_key, 1_700_000_000_000),
			"u00000000000000000000000000000000:aWF0OiAxMDIwMDAwMDAwMDAK..C3/hGRF2woF8p0UDsI3g6dfFQCg="
		);
	}
}
