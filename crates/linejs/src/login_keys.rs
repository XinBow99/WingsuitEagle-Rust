//! E2EE (Letter Sealing) keys handed over during QR login.
//!
//! The QR code URL carries a one-time X25519 public key (`?secret=`). The
//! phone answers with the account's key chain, AES-256-CBC encrypted under
//! the ECDH shared secret. The keys are stored in linejs's format
//! (`e2eeKeys:<keyId>`), where [`crate::E2EE`] finds them.

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use linejs_thrift::{Protocol, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::storage::Storage;
use crate::{Error, Result};

/// The one-time key whose public half goes into the QR code URL.
pub(crate) struct SqrSecret {
	secret: StaticSecret,
	public: PublicKey,
}

impl SqrSecret {
	pub(crate) fn new() -> Self {
		Self::from_bytes(rand::random())
	}

	pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
		let secret = StaticSecret::from(bytes);
		let public = PublicKey::from(&secret);
		Self { secret, public }
	}

	/// Appended to the QR code URL.
	pub(crate) fn url_query(&self) -> String {
		let b64 = STANDARD.encode(self.public.as_bytes());
		let escaped = b64.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
		format!("?secret={escaped}&e2eeVersion=1")
	}
}

/// One E2EE key pair of the account.
#[derive(Clone, PartialEq, Eq)]
pub struct E2EEKeyPair {
	pub key_id: i32,
	pub private_key: [u8; 32],
	pub public_key: [u8; 32],
}

impl std::fmt::Debug for E2EEKeyPair {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("E2EEKeyPair")
			.field("key_id", &self.key_id)
			.field("public_key", &STANDARD.encode(self.public_key))
			.finish_non_exhaustive()
	}
}

impl E2EEKeyPair {
	/// Whether `private_key` really derives `public_key`.
	pub fn is_consistent(&self) -> bool {
		PublicKey::from(&StaticSecret::from(self.private_key)).as_bytes() == &self.public_key
	}

	/// Saves the key as linejs does, under `e2eeKeys:<keyId>`.
	pub fn store(&self, storage: &dyn Storage, e2ee_version: &serde_json::Value) -> Result<()> {
		self.store_as(storage, &format!("e2eeKeys:{}", self.key_id), e2ee_version)
	}

	/// Saves the key under `name`, as a JSON string the way linejs does.
	pub(crate) fn store_as(
		&self,
		storage: &dyn Storage,
		name: &str,
		e2ee_version: &serde_json::Value,
	) -> Result<()> {
		let json = serde_json::json!({
			"keyId": self.key_id,
			"privKey": STANDARD.encode(self.private_key),
			"pubKey": STANDARD.encode(self.public_key),
			"e2eeVersion": e2ee_version,
		});
		storage.set(name, serde_json::to_string(&json)?.into())?;
		Ok(())
	}

	/// Reads a key saved by [`Self::store`] or by linejs. A missing or
	/// malformed entry reads as `None`.
	pub(crate) fn load(storage: &dyn Storage, name: &str) -> Result<Option<Self>> {
		let Some(value) = storage.get(name)? else { return Ok(None) };
		// linejs stores the JSON as a string; accept the object too.
		let json = match value {
			serde_json::Value::String(s) => match serde_json::from_str(&s) {
				Ok(json) => json,
				Err(_) => return Ok(None),
			},
			other => other,
		};
		let key_id = match &json["keyId"] {
			serde_json::Value::Number(n) => n.as_i64().and_then(|n| i32::try_from(n).ok()),
			serde_json::Value::String(s) => s.parse().ok(),
			_ => None,
		};
		let bytes32 = |field: &str| -> Option<[u8; 32]> {
			STANDARD.decode(json[field].as_str()?).ok()?.try_into().ok()
		};
		Ok(match (key_id, bytes32("privKey"), bytes32("pubKey")) {
			(Some(key_id), Some(private_key), Some(public_key)) => {
				Some(Self { key_id, private_key, public_key })
			}
			_ => None,
		})
	}
}

/// The `e2eeInfo` the login response carries: a string map, or the same
/// map as JSON text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginE2EEInfo {
	encrypted_key_chain: String,
	public_key: String,
	key_id: String,
	e2ee_version: serde_json::Value,
}

impl LoginE2EEInfo {
	pub(crate) fn from_value(value: &Value) -> Option<Self> {
		// Normalise both forms to a JSON object.
		let json: serde_json::Map<String, serde_json::Value> = match value {
			Value::Map { entries, .. } => entries
				.iter()
				.filter_map(|(k, v)| {
					let v = match v {
						Value::I32(n) => serde_json::Value::from(*n),
						Value::I64(n) => serde_json::Value::from(*n),
						other => serde_json::Value::from(other.as_str()?),
					};
					Some((k.as_str()?.to_string(), v))
				})
				.collect(),
			Value::Binary(_) => serde_json::from_str(value.as_str()?).ok()?,
			_ => return None,
		};
		let get = |key: &str| json.get(key).cloned();
		let text = |key: &str| match get(key)? {
			serde_json::Value::String(s) => Some(s),
			serde_json::Value::Number(n) => Some(n.to_string()),
			_ => None,
		};
		Some(Self {
			encrypted_key_chain: text("encryptedKeyChain")?,
			public_key: text("publicKey")?,
			key_id: text("keyId")?,
			e2ee_version: get("e2eeVersion").unwrap_or(serde_json::Value::Null),
		})
	}

	/// Decrypts the key chain. Returns every generation, and the index of
	/// the current one (`keyId`).
	pub(crate) fn decrypt(&self, secret: &SqrSecret) -> Result<(Vec<E2EEKeyPair>, usize)> {
		let bad = |what: &str| Error::E2EE(format!("login key chain: {what}"));
		let encrypted = STANDARD.decode(&self.encrypted_key_chain).map_err(|_| bad("bad base64"))?;
		let peer: [u8; 32] = STANDARD
			.decode(&self.public_key)
			.ok()
			.and_then(|b| b.try_into().ok())
			.ok_or_else(|| bad("bad public key"))?;
		let shared = secret.secret.diffie_hellman(&PublicKey::from(peer));
		let key = Sha256::new().chain_update(shared.as_bytes()).chain_update(b"Key").finalize();
		let iv_full = Sha256::new().chain_update(shared.as_bytes()).chain_update(b"IV").finalize();
		let iv: [u8; 16] = std::array::from_fn(|i| iv_full[i] ^ iv_full[16 + i]);
		// No padding check: the Thrift decoder stops at the struct end.
		let plain = cbc::Decryptor::<Aes256>::new(&key, &iv.into())
			.decrypt_padded_vec_mut::<NoPadding>(&encrypted)
			.map_err(|_| bad("not block aligned"))?;
		let chain = Protocol::Compact.decode_struct(&plain).map_err(|_| bad("not a Thrift struct"))?;

		let entries = chain.get(1).and_then(Value::as_items).filter(|e| !e.is_empty());
		let entries = entries.ok_or_else(|| bad("empty"))?;
		let mut keys: Vec<E2EEKeyPair> = Vec::with_capacity(entries.len());
		for entry in entries {
			let s = entry.as_struct().ok_or_else(|| bad("malformed entry"))?;
			let key_id = s.get(2).and_then(Value::as_i32).ok_or_else(|| bad("missing keyId"))?;
			let bytes32 = |id| -> Option<[u8; 32]> { s.get(id)?.as_bytes()?.try_into().ok() };
			let pair = E2EEKeyPair {
				key_id,
				public_key: bytes32(4).ok_or_else(|| bad("bad public key"))?,
				private_key: bytes32(5).ok_or_else(|| bad("bad private key"))?,
			};
			if keys.iter().any(|k| k.key_id == key_id) {
				return Err(bad("duplicate keyId"));
			}
			if !pair.is_consistent() {
				return Err(bad("key pair does not match"));
			}
			keys.push(pair);
		}
		let current = keys
			.iter()
			.position(|k| k.key_id.to_string() == self.key_id)
			.ok_or_else(|| bad("requested keyId is absent"))?;
		Ok((keys, current))
	}

	pub(crate) fn e2ee_version(&self) -> &serde_json::Value {
		&self.e2ee_version
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::storage::MemoryStorage;

	fn hex(s: &str) -> Vec<u8> {
		(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
	}

	fn map(pairs: &[(&str, &str)]) -> Value {
		Value::Map {
			key: linejs_thrift::TType::String,
			value: linejs_thrift::TType::String,
			entries: pairs.iter().map(|(k, v)| (Value::string(*k), Value::string(*v))).collect(),
		}
	}

	// Made with tweetnacl and node:crypto, independently of this code.
	const CHAIN: &str = "XWMXI9Iy4+XOFc1sGNUb/E773HdKNRqaCvqPGkLKh8IebuUcrtsPcxS3a26zoIGgw9HzfiEzIfRKs8Ffey+m15XQ4hhXrfVHBxeqRUcrF+5n4HaIki45EzWXMH3uq+Swr6AFgSiaNMhuD0tgAbvdQRbxFV2jPjx/mmRs9/uYF8oa2lpXrzW3+aoYhlX6bDHZO8oGBPE2xqZy94SaxrcjMA==";
	const PHONE_PUB: &str = "c+eZcckRAClyNjKoC3B79PYsEldjNG4ehxjWwNzDqjo=";

	fn device_secret() -> SqrSecret {
		let bytes = hex("01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da");
		SqrSecret::from_bytes(bytes.try_into().unwrap())
	}

	#[test]
	fn qr_url_query() {
		assert_eq!(
			device_secret().url_query(),
			"?secret=yP7Kgb4ZbN8sreq%2FE8SQPXYy3OSVWqaLbl2a3vVOJhY%3D&e2eeVersion=1"
		);
	}

	#[test]
	fn decrypts_key_chain_from_nacl() {
		let info = LoginE2EEInfo::from_value(&map(&[
			("encryptedKeyChain", CHAIN),
			("publicKey", PHONE_PUB),
			("keyId", "9"),
			("e2eeVersion", "1"),
		]))
		.unwrap();
		let (keys, current) = info.decrypt(&device_secret()).unwrap();
		assert_eq!(keys.iter().map(|k| k.key_id).collect::<Vec<_>>(), [7, 9]);
		assert_eq!(current, 1);
		assert_eq!(STANDARD.encode(keys[0].public_key), "u1D/noKldM+/gg6X9g+5wUPsdBXPUU+M/Zjv9Z4FlhQ=");
		assert_eq!(STANDARD.encode(keys[0].private_key), "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=");
		assert_eq!(STANDARD.encode(keys[1].public_key), "905bt1FdVlJ0lnr3XYhJfcb8f81gfandkaYX24atARA=");

		let storage = MemoryStorage::new();
		keys[0].store(&storage, info.e2ee_version()).unwrap();
		let stored: serde_json::Value =
			serde_json::from_str(&storage.get_string("e2eeKeys:7").unwrap().unwrap()).unwrap();
		assert_eq!(stored["keyId"], 7);
		assert_eq!(stored["e2eeVersion"], "1");
		assert_eq!(stored["privKey"], "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=");
	}

	#[test]
	fn rejects_wrong_secret_and_missing_key_id() {
		let info = |key_id: &str| {
			LoginE2EEInfo::from_value(&map(&[
				("encryptedKeyChain", CHAIN),
				("publicKey", PHONE_PUB),
				("keyId", key_id),
			]))
			.unwrap()
		};
		assert!(info("9").decrypt(&SqrSecret::new()).is_err());
		assert!(info("8").decrypt(&device_secret()).is_err());
		// JSON text form.
		let json = serde_json::json!({"encryptedKeyChain": CHAIN, "publicKey": PHONE_PUB, "keyId": 9});
		let from_json = LoginE2EEInfo::from_value(&Value::string(json.to_string())).unwrap();
		assert_eq!(from_json.decrypt(&device_secret()).unwrap().1, 1);
	}
}
