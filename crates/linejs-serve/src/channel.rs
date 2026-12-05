//! Application-layer encryption between the web frontend (`web/secure.js`)
//! and this server, byte for byte as WingsuitEagle's `secure-channel.ts`:
//!
//! 1. Handshake: ephemeral ECDH P-256 on both sides. The session key is
//!    `HKDF-SHA256(ECDH secret, salt = SHA-256("linejs-web/1 token:" + token),
//!    info = "linejs-web/1 session" || clientKey || serverKey)`, 32 bytes for
//!    AES-256-GCM. Only someone who knows the token derives the same key,
//!    and the token itself never crosses the wire.
//! 2. Sealed frames: `iv (12) || ciphertext || tag (16)`, with a purpose
//!    string as additional data.
//! 3. Requests carry a sequence number (microseconds since the epoch); the
//!    server refuses repeats and numbers behind its replay window.

use std::collections::HashSet;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const PROTOCOL: &str = "linejs-web/1";
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// Requests may arrive out of order within this window (2 minutes, in µs).
const REPLAY_WINDOW: i64 = 120_000_000;
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

pub type Key = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelError(pub &'static str);

impl std::fmt::Display for ChannelError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(self.0)
	}
}

pub mod aad {
	use super::PROTOCOL;

	pub fn request() -> String {
		format!("{PROTOCOL} req")
	}
	pub fn response(seq: i64) -> String {
		format!("{PROTOCOL} res {seq}")
	}
	pub fn event() -> String {
		format!("{PROTOCOL} evt")
	}
	pub fn confirm_client(id: &str) -> String {
		format!("{PROTOCOL} confirm-client {id}")
	}
	pub fn confirm_server(id: &str) -> String {
		format!("{PROTOCOL} confirm-server {id}")
	}
}

/// Server half of the handshake with a fresh key pair: our raw public key
/// and the session key.
pub fn derive_server_key(client_key: &[u8], token: &str) -> Result<(Vec<u8>, Key), ChannelError> {
	derive_with(&SecretKey::random(&mut rand::rngs::OsRng), client_key, token)
}

pub fn derive_with(
	secret: &SecretKey,
	client_key: &[u8],
	token: &str,
) -> Result<(Vec<u8>, Key), ChannelError> {
	if client_key.len() != 65 || client_key[0] != 0x04 {
		return Err(ChannelError("Expected an uncompressed P-256 public key."));
	}
	let client = PublicKey::from_sec1_bytes(client_key).map_err(|_| ChannelError("Invalid public key."))?;
	let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), client.as_affine());
	let server_key = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
	let salt = Sha256::digest(format!("{PROTOCOL} token:{token}"));
	let info = [format!("{PROTOCOL} session").as_bytes(), client_key, &server_key].concat();
	let mut key = [0u8; 32];
	Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes())
		.expand(&info, &mut key)
		.expect("32 bytes is a valid HKDF length");
	Ok((server_key, key))
}

pub fn seal(key: &Key, plaintext: &[u8], aad: &str) -> Vec<u8> {
	let mut iv = [0u8; IV_BYTES];
	rand::rngs::OsRng.fill_bytes(&mut iv);
	let body = Aes256Gcm::new(key.into())
		.encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: aad.as_bytes() })
		.expect("AES-GCM encryption does not fail for in-memory data");
	[&iv[..], &body].concat()
}

pub fn open(key: &Key, frame: &[u8], aad: &str) -> Result<Vec<u8>, ChannelError> {
	if frame.len() < IV_BYTES + TAG_BYTES {
		return Err(ChannelError("Sealed frame is too short."));
	}
	Aes256Gcm::new(key.into())
		.decrypt(
			Nonce::from_slice(&frame[..IV_BYTES]),
			Payload { msg: &frame[IV_BYTES..], aad: aad.as_bytes() },
		)
		.map_err(|_| ChannelError("Could not decrypt: wrong key or tampered data."))
}

/// `u32 header length || header JSON || body bytes`.
pub fn encode_frame(header: &Value, body: &[u8]) -> Vec<u8> {
	let json = serde_json::to_vec(header).expect("JSON values serialize");
	let mut out = Vec::with_capacity(4 + json.len() + body.len());
	out.extend_from_slice(&(json.len() as u32).to_be_bytes());
	out.extend_from_slice(&json);
	out.extend_from_slice(body);
	out
}

pub fn decode_frame(frame: &[u8]) -> Result<(Map<String, Value>, &[u8]), ChannelError> {
	if frame.len() < 4 {
		return Err(ChannelError("Frame is too short."));
	}
	let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
	let end = 4usize.checked_add(length).filter(|end| *end <= frame.len());
	let end = end.ok_or(ChannelError("Frame header is truncated."))?;
	match serde_json::from_slice(&frame[4..end]) {
		Ok(Value::Object(header)) => Ok((header, &frame[end..])),
		Ok(_) => Err(ChannelError("Frame header is not an object.")),
		Err(_) => Err(ChannelError("Frame header is not JSON.")),
	}
}

/// Rejects request sequence numbers that were already used or are too old.
#[derive(Debug, Default)]
pub struct ReplayGuard {
	highest: i64,
	seen: HashSet<i64>,
}

impl ReplayGuard {
	/// `seq` as the header carries it: it must be a positive safe integer.
	pub fn accept(&mut self, seq: &Value) -> Option<i64> {
		let seq = seq.as_i64().filter(|s| *s > 0 && *s <= MAX_SAFE_INTEGER)?;
		if seq <= self.highest - REPLAY_WINDOW || !self.seen.insert(seq) {
			return None;
		}
		if seq > self.highest {
			self.highest = seq;
			self.seen.retain(|old| *old > seq - REPLAY_WINDOW);
		}
		Some(seq)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex(s: &str) -> Vec<u8> {
		(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
	}

	// Made with Node's crypto, following secure-channel.ts.
	const TOKEN: &str = "fixture-token-123456";
	const CLIENT_KEY: &str = "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285";
	const SERVER_KEY: &str = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
	const KEY: &str = "36462350212cc117bb6d4b3ed7e50e0bff8498a52fc7309dd397610fce7d3d8e";
	const REQUEST: &str = "070707070707070707070707ca5148e613b4bd17c0b4029d1da2a586b028bfd860a0688e7720ade66eede6d9006715e5c63b7655801c0bcbe155649c1d94459916ecaf62d5a77a3ff167f53f0456f192a88e1f8615e3711fb9acaecda331e4de554f75e4ebe37307919a9de1";

	fn fixture_key() -> Key {
		hex(KEY).try_into().unwrap()
	}

	#[test]
	fn derives_the_session_key_as_node_does() {
		let secret = SecretKey::from_slice(&[0x11; 32]).unwrap();
		let (server_key, key) = derive_with(&secret, &hex(CLIENT_KEY), TOKEN).unwrap();
		assert_eq!(server_key, hex(SERVER_KEY));
		assert_eq!(key, fixture_key());
		// Another token gives another key.
		let (_, other) = derive_with(&secret, &hex(CLIENT_KEY), "another-token-1234").unwrap();
		assert_ne!(other, key);
	}

	#[test]
	fn opens_a_frame_node_sealed() {
		let plain = open(&fixture_key(), &hex(REQUEST), &aad::request()).unwrap();
		let (header, body) = decode_frame(&plain).unwrap();
		assert_eq!(header["path"], "/api/state");
		assert_eq!(header["seq"], 1733000000000001i64);
		assert_eq!(body, b"body");
		assert!(open(&fixture_key(), &hex(REQUEST), &aad::event()).is_err());
	}

	#[test]
	fn seals_and_opens() {
		let key = fixture_key();
		let sealed = seal(&key, b"hello", &aad::response(5));
		assert_eq!(open(&key, &sealed, &aad::response(5)).unwrap(), b"hello");
		assert!(open(&key, &sealed, &aad::response(6)).is_err());
		let frame = encode_frame(&serde_json::json!({ "seq": 5 }), b"xyz");
		let (header, body) = decode_frame(&frame).unwrap();
		assert_eq!((header["seq"].as_i64(), body), (Some(5), &b"xyz"[..]));
		assert!(decode_frame(&[0, 0, 0, 9, b'{']).is_err());
	}

	#[test]
	fn refuses_bad_client_keys() {
		assert!(derive_server_key(&[4; 65], TOKEN).is_err());
		assert!(derive_server_key(&[4; 33], TOKEN).is_err());
	}

	#[test]
	fn replay_guard() {
		let mut guard = ReplayGuard::default();
		let base = 1_733_000_000_000_000i64;
		assert_eq!(guard.accept(&base.into()), Some(base));
		assert_eq!(guard.accept(&base.into()), None);
		assert_eq!(guard.accept(&(base - 1).into()), Some(base - 1));
		assert_eq!(guard.accept(&(base + 200_000_000).into()), Some(base + 200_000_000));
		assert_eq!(guard.accept(&(base + 1).into()), None, "behind the window");
		assert_eq!(guard.accept(&Value::from(1.5)), None);
		assert_eq!(guard.accept(&Value::from(-3)), None);
		assert_eq!(guard.accept(&Value::from("7")), None);
	}
}
