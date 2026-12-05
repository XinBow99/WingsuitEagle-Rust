//! The session file encrypted at rest, in WingsuitEagle's
//! `linejs-profile+enc` envelope:
//!
//! ```text
//! passphrase ──scrypt(salt)──▶ KEK ──AES-256-GCM──▶ wrapped DEK
//! DEK (random 256-bit) ──AES-256-GCM──▶ the session JSON
//! ```
//!
//! The JSON inside is what `storage.json` holds (the auth token, the E2EE
//! keys, the device). [`EncryptedStorage`] keeps it decrypted in memory
//! once unlocked and seals it again, with a fresh IV, on every change.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use linejs::Storage;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;

pub const FORMAT: &str = "linejs-profile+enc";
pub const VERSION: u32 = 1;
pub const MIN_PASSPHRASE_CHARS: usize = 8;
/// The profile name inside the envelope; it is bound into the AAD.
pub const DEFAULT_NAME: &str = "default";
const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// scrypt cost: about 128 MiB and a few hundred milliseconds per unlock.
#[derive(Debug, Clone, Copy)]
pub struct ScryptParams {
	pub n: u64,
	pub r: u32,
	pub p: u32,
}

pub const DEFAULT_SCRYPT: ScryptParams = ScryptParams { n: 1 << 17, r: 8, p: 1 };

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kdf {
	pub alg: String,
	#[serde(rename = "N")]
	pub n: u64,
	pub r: u32,
	pub p: u32,
	pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKey {
	#[serde(rename = "type")]
	pub kind: String,
	pub wrapped: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFile {
	pub format: String,
	pub version: u32,
	pub name: String,
	pub kdf: Kdf,
	pub keys: Vec<WrappedKey>,
	/// base64 of `iv (12) || ciphertext || tag (16)`.
	pub data: String,
}

/// An unlocked data key with its passphrase wrapping.
#[derive(Clone)]
pub struct ProfileKey {
	dek: [u8; KEY_BYTES],
	kdf: Kdf,
	wrapped: String,
	name: String,
}

impl std::fmt::Debug for ProfileKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ProfileKey").field("name", &self.name).finish_non_exhaustive()
	}
}

#[derive(Debug)]
pub enum ProfileError {
	WrongPassphrase,
	Invalid(String),
	Io(io::Error),
}

impl std::fmt::Display for ProfileError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::WrongPassphrase => f.write_str("wrong passphrase"),
			Self::Invalid(reason) => write!(f, "the encrypted session file is damaged ({reason})"),
			Self::Io(e) => write!(f, "{e}"),
		}
	}
}

impl std::error::Error for ProfileError {}

impl From<io::Error> for ProfileError {
	fn from(e: io::Error) -> Self {
		Self::Io(e)
	}
}

/// Whether a JSON document is an encrypted envelope.
pub fn is_encrypted(json: &Value) -> bool {
	json.get("format").and_then(Value::as_str) == Some(FORMAT)
}

fn aad(purpose: &str, name: &str) -> Vec<u8> {
	format!("{FORMAT}/{VERSION} {purpose}\0{name}").into_bytes()
}

fn seal(key: &[u8; KEY_BYTES], plaintext: &[u8], aad: &[u8]) -> String {
	let mut iv = [0u8; IV_BYTES];
	rand::rngs::OsRng.fill_bytes(&mut iv);
	let body = Aes256Gcm::new(key.into())
		.encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad })
		.expect("AES-GCM encryption does not fail for in-memory data");
	STANDARD.encode([&iv[..], &body].concat())
}

/// `None` when the key is wrong or the data was changed.
fn open(key: &[u8], sealed: &str, aad: &[u8]) -> Option<Vec<u8>> {
	let bytes = STANDARD.decode(sealed).ok()?;
	if bytes.len() < IV_BYTES + TAG_BYTES || key.len() != KEY_BYTES {
		return None;
	}
	Aes256Gcm::new_from_slice(key)
		.ok()?
		.decrypt(Nonce::from_slice(&bytes[..IV_BYTES]), Payload { msg: &bytes[IV_BYTES..], aad })
		.ok()
}

fn derive_kek(passphrase: &str, salt: &[u8], kdf: &Kdf) -> Result<[u8; KEY_BYTES], ProfileError> {
	let log_n = kdf.n.trailing_zeros() as u8;
	let params = scrypt::Params::new(log_n, kdf.r, kdf.p, KEY_BYTES)
		.map_err(|_| ProfileError::Invalid("unsupported key derivation parameters".into()))?;
	let mut kek = [0u8; KEY_BYTES];
	let passphrase: String = passphrase.nfc().collect();
	scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut kek)
		.map_err(|_| ProfileError::Invalid("unsupported key derivation parameters".into()))?;
	Ok(kek)
}

/// Bounds for parameters read from a file, so a crafted file cannot
/// exhaust memory.
fn check_kdf(kdf: &Kdf) -> Result<(), ProfileError> {
	let Kdf { n, r, p, .. } = *kdf;
	let ok = kdf.alg == "scrypt"
		&& (1 << 10..=1 << 20).contains(&n)
		&& n.is_power_of_two()
		&& (1..=32).contains(&r)
		&& (1..=16).contains(&p)
		&& 128 * n * u64::from(r) <= 1 << 29;
	if ok { Ok(()) } else { Err(ProfileError::Invalid("unsupported key derivation parameters".into())) }
}

pub fn check_passphrase(passphrase: &str) -> Result<(), String> {
	if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
		return Err(format!("the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"));
	}
	Ok(())
}

impl ProfileKey {
	/// A new random data key protected by `passphrase`. Runs scrypt.
	pub fn create(passphrase: &str, name: &str, params: ScryptParams) -> Result<Self, ProfileError> {
		check_passphrase(passphrase).map_err(ProfileError::Invalid)?;
		let mut dek = [0u8; KEY_BYTES];
		let mut salt = [0u8; 16];
		rand::rngs::OsRng.fill_bytes(&mut dek);
		rand::rngs::OsRng.fill_bytes(&mut salt);
		let kdf =
			Kdf { alg: "scrypt".into(), n: params.n, r: params.r, p: params.p, salt: STANDARD.encode(salt) };
		let kek = derive_kek(passphrase, &salt, &kdf)?;
		let wrapped = seal(&kek, &dek, &aad("key", name));
		Ok(Self { dek, kdf, wrapped, name: name.to_string() })
	}

	/// Whether `passphrase` unwraps this very data key. Runs scrypt.
	pub fn verify(&self, passphrase: &str) -> bool {
		let Ok(salt) = STANDARD.decode(&self.kdf.salt) else { return false };
		let Ok(kek) = derive_kek(passphrase, &salt, &self.kdf) else { return false };
		open(&kek, &self.wrapped, &aad("key", &self.name)).is_some_and(|dek| bool::from(dek.ct_eq(&self.dek)))
	}

	pub fn seal(&self, json: &str) -> EncryptedFile {
		EncryptedFile {
			format: FORMAT.into(),
			version: VERSION,
			name: self.name.clone(),
			kdf: self.kdf.clone(),
			keys: vec![WrappedKey { kind: "passphrase".into(), wrapped: self.wrapped.clone() }],
			data: seal(&self.dek, json.as_bytes(), &aad("data", &self.name)),
		}
	}
}

impl EncryptedFile {
	pub fn read(path: &Path) -> Result<Self, ProfileError> {
		let text = std::fs::read_to_string(path)?;
		serde_json::from_str(&text).map_err(|e| ProfileError::Invalid(e.to_string()))
	}

	/// Decrypts the file. Runs scrypt.
	pub fn unseal(&self, passphrase: &str) -> Result<(ProfileKey, String), ProfileError> {
		if self.format != FORMAT || self.version != VERSION {
			return Err(ProfileError::Invalid(format!("unsupported version {}", self.version)));
		}
		check_kdf(&self.kdf)?;
		let salt = STANDARD.decode(&self.kdf.salt).map_err(|_| ProfileError::Invalid("bad salt".into()))?;
		let wrapped = self.keys.iter().find(|k| k.kind == "passphrase");
		let wrapped = wrapped.ok_or_else(|| ProfileError::Invalid("no passphrase key".into()))?;
		let kek = derive_kek(passphrase, &salt, &self.kdf)?;
		let dek =
			open(&kek, &wrapped.wrapped, &aad("key", &self.name)).ok_or(ProfileError::WrongPassphrase)?;
		let dek: [u8; KEY_BYTES] = dek.try_into().map_err(|_| ProfileError::WrongPassphrase)?;
		let json = open(&dek, &self.data, &aad("data", &self.name))
			.ok_or_else(|| ProfileError::Invalid("the data does not match its key".into()))?;
		let json = String::from_utf8(json).map_err(|_| ProfileError::Invalid("not UTF-8".into()))?;
		let key = ProfileKey {
			dek,
			kdf: self.kdf.clone(),
			wrapped: wrapped.wrapped.clone(),
			name: self.name.clone(),
		};
		Ok((key, json))
	}
}

/// Writes a sibling file and renames it over, so a crash cannot leave a
/// half-written session behind.
pub fn write_atomic(path: &Path, contents: &str) -> io::Result<()> {
	let tmp = path.with_extension("json.tmp");
	std::fs::write(&tmp, contents)?;
	std::fs::rename(&tmp, path)
}

/// linejs storage kept in an encrypted session file.
pub struct EncryptedStorage {
	path: PathBuf,
	key: ProfileKey,
	data: Mutex<BTreeMap<String, Value>>,
}

impl EncryptedStorage {
	/// Unlocks the file at `path`. Runs scrypt: call it off the async
	/// threads.
	pub fn unlock(path: &Path, passphrase: &str) -> Result<Self, ProfileError> {
		let (key, json) = EncryptedFile::read(path)?.unseal(passphrase)?;
		let data: Map<String, Value> =
			serde_json::from_str(&json).map_err(|e| ProfileError::Invalid(e.to_string()))?;
		Ok(Self { path: path.to_path_buf(), key, data: Mutex::new(data.into_iter().collect()) })
	}

	pub fn key(&self) -> &ProfileKey {
		&self.key
	}

	fn update(&self, f: impl FnOnce(&mut BTreeMap<String, Value>)) -> io::Result<()> {
		let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
		f(&mut data);
		let json = serde_json::to_string(&*data)?;
		write_atomic(&self.path, &serde_json::to_string_pretty(&self.key.seal(&json))?)
	}
}

impl Storage for EncryptedStorage {
	fn get(&self, key: &str) -> io::Result<Option<Value>> {
		Ok(self.data.lock().unwrap_or_else(|e| e.into_inner()).get(key).cloned())
	}

	fn set(&self, key: &str, value: Value) -> io::Result<()> {
		self.update(|data| {
			data.insert(key.to_string(), value);
		})
	}

	fn delete(&self, key: &str) -> io::Result<()> {
		self.update(|data| {
			data.remove(key);
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Made with Node's crypto as profile-crypto.ts does, with N = 1024.
	const NODE_FILE: &str = r#"{"format":"linejs-profile+enc","version":1,"name":"default","kdf":{"alg":"scrypt","N":1024,"r":8,"p":1,"salt":"AwMDAwMDAwMDAwMDAwMDAw=="},"keys":[{"type":"passphrase","wrapped":"AQEBAQEBAQEBAQEBxQWHntil1n+Sii5CXI2RPbhDMZIp52MlPzB8p3Terei8Sa5sEg7LHFyfCZteYUWx"}],"data":"AgICAgICAgICAgICgTaHASoqxCuEhnUS7LkOQFcTCUz88SGqY7pey93Bsokg1cVu8KNYlCTYPkOdN3s/+5K2elmR"}"#;
	const FAST: ScryptParams = ScryptParams { n: 1024, r: 8, p: 1 };

	#[test]
	fn opens_a_file_node_sealed() {
		let file: EncryptedFile = serde_json::from_str(NODE_FILE).unwrap();
		let (key, json) = file.unseal("correct horse battery").unwrap();
		assert_eq!(json, r#"{"authToken":"tok","device":"IOSIPAD"}"#);
		assert_eq!(key.dek, [9; 32]);
		assert!(key.verify("correct horse battery"));
		assert!(!key.verify("wrong horse battery"));
		assert!(matches!(file.unseal("wrong horse battery"), Err(ProfileError::WrongPassphrase)));
	}

	#[test]
	fn refuses_costly_parameters() {
		let mut file: EncryptedFile = serde_json::from_str(NODE_FILE).unwrap();
		file.kdf.n = 1 << 22;
		assert!(matches!(file.unseal("correct horse battery"), Err(ProfileError::Invalid(_))));
	}

	#[test]
	fn storage_round_trip() {
		let dir = std::env::temp_dir().join(format!("linejs-serve-profile-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("storage.json");
		let key = ProfileKey::create("a long passphrase", DEFAULT_NAME, FAST).unwrap();
		write_atomic(&path, &serde_json::to_string(&key.seal(r#"{"authToken":"t1"}"#)).unwrap()).unwrap();

		let storage = EncryptedStorage::unlock(&path, "a long passphrase").unwrap();
		assert_eq!(storage.get_string("authToken").unwrap().as_deref(), Some("t1"));
		storage.set("authToken", "secret-token-2".into()).unwrap();
		let text = std::fs::read_to_string(&path).unwrap();
		// Base64 ciphertext cannot hold "-", so this never matches by chance.
		assert!(!text.contains("secret-token-2"), "the token must not reach the disk in the clear");
		assert!(!text.contains("authToken"), "nor the storage keys");
		assert!(is_encrypted(&serde_json::from_str(&text).unwrap()));

		let again = EncryptedStorage::unlock(&path, "a long passphrase").unwrap();
		assert_eq!(again.get_string("authToken").unwrap().as_deref(), Some("secret-token-2"));
		assert!(matches!(
			EncryptedStorage::unlock(&path, "not the passphrase"),
			Err(ProfileError::WrongPassphrase)
		));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn short_passphrases_are_refused() {
		assert!(ProfileKey::create("short", DEFAULT_NAME, FAST).is_err());
	}
}
