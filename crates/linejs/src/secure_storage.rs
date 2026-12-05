//! A session file encrypted with a passphrase, in WingsuitEagle's
//! `linejs-profile+enc` envelope:
//!
//! ```text
//! passphrase ──scrypt(random salt)──▶ KEK ──AES-256-GCM──▶ wrapped DEK
//! DEK (random 256-bit) ──AES-256-GCM──▶ the session JSON
//! ```
//!
//! The JSON inside is what [`FileStorage`](crate::FileStorage) would keep
//! in the clear: the auth token, the refresh token, the E2EE private keys.
//! [`EncryptedFileStorage`] keeps it decrypted in memory once unlocked and
//! seals it again, with a fresh IV, on every change. Changing the
//! passphrase only wraps the same data key again.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;

use crate::storage::Storage;

pub const FORMAT: &str = "linejs-profile+enc";
pub const VERSION: u32 = 1;
pub const MIN_PASSPHRASE_CHARS: usize = 8;
/// The profile name inside the envelope; it is bound into the AAD.
const NAME: &str = "default";
const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// scrypt cost. [`ScryptParams::DEFAULT`] takes about 128 MiB and a few
/// hundred milliseconds, once per unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptParams {
	pub n: u64,
	pub r: u32,
	pub p: u32,
}

impl ScryptParams {
	pub const DEFAULT: Self = Self { n: 1 << 17, r: 8, p: 1 };
	/// Cheap parameters, for tests only.
	pub const INSECURE_FAST: Self = Self { n: 1 << 10, r: 8, p: 1 };
}

/// What is at a session file's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
	Missing,
	/// A plain JSON session, as [`FileStorage`](crate::FileStorage) writes.
	Plain,
	Encrypted,
}

/// What [`EncryptedFileStorage::open`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
	/// Decrypted an existing encrypted file.
	Unlocked,
	/// Made a new, empty encrypted file.
	Created,
	/// Encrypted a plain session file in place.
	Migrated,
}

#[derive(Debug, thiserror::Error)]
pub enum SecureStorageError {
	#[error("wrong passphrase")]
	WrongPassphrase,
	#[error("the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")]
	WeakPassphrase,
	#[error("the encrypted session file is damaged ({0})")]
	Damaged(String),
	#[error(transparent)]
	Io(#[from] io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kdf {
	alg: String,
	#[serde(rename = "N")]
	n: u64,
	r: u32,
	p: u32,
	salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WrappedKey {
	#[serde(rename = "type")]
	kind: String,
	wrapped: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
	format: String,
	version: u32,
	name: String,
	kdf: Kdf,
	keys: Vec<WrappedKey>,
	/// base64 of `iv (12) || ciphertext || tag (16)`.
	data: String,
}

/// An unlocked data key with its passphrase wrapping.
#[derive(Clone)]
struct DataKey {
	dek: [u8; KEY_BYTES],
	kdf: Kdf,
	wrapped: String,
	name: String,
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

fn damaged(reason: &str) -> SecureStorageError {
	SecureStorageError::Damaged(reason.into())
}

fn derive_kek(passphrase: &str, salt: &[u8], kdf: &Kdf) -> Result<[u8; KEY_BYTES], SecureStorageError> {
	// Bounds for parameters read from a file, so a crafted file cannot
	// exhaust memory.
	let Kdf { n, r, p, .. } = *kdf;
	let sane = kdf.alg == "scrypt"
		&& (1 << 10..=1 << 20).contains(&n)
		&& n.is_power_of_two()
		&& (1..=32).contains(&r)
		&& (1..=16).contains(&p)
		&& 128 * n * u64::from(r) <= 1 << 29;
	let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, KEY_BYTES)
		.ok()
		.filter(|_| sane)
		.ok_or_else(|| damaged("unsupported key derivation parameters"))?;
	let passphrase: String = passphrase.nfc().collect();
	let mut kek = [0u8; KEY_BYTES];
	scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut kek)
		.map_err(|_| damaged("unsupported key derivation parameters"))?;
	Ok(kek)
}

/// Checks a new passphrase: at least [`MIN_PASSPHRASE_CHARS`] characters.
pub fn check_passphrase(passphrase: &str) -> Result<(), SecureStorageError> {
	if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
		return Err(SecureStorageError::WeakPassphrase);
	}
	Ok(())
}

impl DataKey {
	fn wrap(
		dek: [u8; KEY_BYTES],
		passphrase: &str,
		params: ScryptParams,
	) -> Result<Self, SecureStorageError> {
		check_passphrase(passphrase)?;
		let mut salt = [0u8; 16];
		rand::rngs::OsRng.fill_bytes(&mut salt);
		let kdf =
			Kdf { alg: "scrypt".into(), n: params.n, r: params.r, p: params.p, salt: STANDARD.encode(salt) };
		let kek = derive_kek(passphrase, &salt, &kdf)?;
		let wrapped = seal(&kek, &dek, &aad("key", NAME));
		Ok(Self { dek, kdf, wrapped, name: NAME.into() })
	}

	fn create(passphrase: &str, params: ScryptParams) -> Result<Self, SecureStorageError> {
		let mut dek = [0u8; KEY_BYTES];
		rand::rngs::OsRng.fill_bytes(&mut dek);
		Self::wrap(dek, passphrase, params)
	}

	fn verify(&self, passphrase: &str) -> bool {
		let Ok(salt) = STANDARD.decode(&self.kdf.salt) else { return false };
		let Ok(kek) = derive_kek(passphrase, &salt, &self.kdf) else { return false };
		open(&kek, &self.wrapped, &aad("key", &self.name)).is_some_and(|dek| bool::from(dek.ct_eq(&self.dek)))
	}

	fn seal(&self, json: &str) -> Envelope {
		Envelope {
			format: FORMAT.into(),
			version: VERSION,
			name: self.name.clone(),
			kdf: self.kdf.clone(),
			keys: vec![WrappedKey { kind: "passphrase".into(), wrapped: self.wrapped.clone() }],
			data: seal(&self.dek, json.as_bytes(), &aad("data", &self.name)),
		}
	}
}

impl Envelope {
	fn unseal(&self, passphrase: &str) -> Result<(DataKey, String), SecureStorageError> {
		if self.format != FORMAT || self.version != VERSION {
			return Err(damaged("unsupported format version"));
		}
		let salt = STANDARD.decode(&self.kdf.salt).map_err(|_| damaged("bad salt"))?;
		let wrapped =
			self.keys.iter().find(|k| k.kind == "passphrase").ok_or_else(|| damaged("no passphrase key"))?;
		let kek = derive_kek(passphrase, &salt, &self.kdf)?;
		let dek = open(&kek, &wrapped.wrapped, &aad("key", &self.name))
			.ok_or(SecureStorageError::WrongPassphrase)?;
		let dek: [u8; KEY_BYTES] = dek.try_into().map_err(|_| SecureStorageError::WrongPassphrase)?;
		let json = open(&dek, &self.data, &aad("data", &self.name))
			.ok_or_else(|| damaged("the data does not match its key"))?;
		let json = String::from_utf8(json).map_err(|_| damaged("not UTF-8"))?;
		let key =
			DataKey { dek, kdf: self.kdf.clone(), wrapped: wrapped.wrapped.clone(), name: self.name.clone() };
		Ok((key, json))
	}
}

/// Writes a sibling file and renames it over, so a crash cannot leave a
/// half-written session behind.
fn write_atomic(path: &Path, contents: &str) -> io::Result<()> {
	let mut tmp = path.as_os_str().to_owned();
	tmp.push(".tmp");
	let tmp = PathBuf::from(tmp);
	std::fs::write(&tmp, contents)?;
	std::fs::rename(&tmp, path)
}

fn parse_object(text: &str) -> Result<Map<String, Value>, SecureStorageError> {
	if text.trim().is_empty() {
		return Ok(Map::new());
	}
	match serde_json::from_str(text) {
		Ok(Value::Object(map)) => Ok(map),
		_ => Err(damaged("not a JSON object")),
	}
}

/// linejs storage kept in a passphrase-encrypted file.
///
/// Opening and changing the passphrase run scrypt, which takes a moment:
/// call them off async threads (`tokio::task::spawn_blocking`).
pub struct EncryptedFileStorage {
	path: PathBuf,
	key: Mutex<DataKey>,
	data: Mutex<BTreeMap<String, Value>>,
}

impl std::fmt::Debug for EncryptedFileStorage {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("EncryptedFileStorage").field("path", &self.path).finish_non_exhaustive()
	}
}

impl EncryptedFileStorage {
	/// What is at `path`: nothing, a plain session or an encrypted one.
	/// Ask for a new passphrase twice unless it is [`FileState::Encrypted`].
	pub fn state(path: impl AsRef<Path>) -> io::Result<FileState> {
		match std::fs::read_to_string(path) {
			Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FileState::Missing),
			Err(e) => Err(e),
			Ok(text) => {
				let format = serde_json::from_str::<Value>(&text).ok().and_then(|v| v.get("format").cloned());
				Ok(if format.as_ref().and_then(Value::as_str) == Some(FORMAT) {
					FileState::Encrypted
				} else {
					FileState::Plain
				})
			}
		}
	}

	/// Unlocks the file at `path`. A missing file is created, and a plain
	/// session file is encrypted in place, with `passphrase` as the new
	/// passphrase.
	pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<(Self, Opened), SecureStorageError> {
		Self::open_with(path, passphrase, ScryptParams::DEFAULT)
	}

	/// [`open`](Self::open) with the scrypt cost for new files.
	pub fn open_with(
		path: impl AsRef<Path>,
		passphrase: &str,
		params: ScryptParams,
	) -> Result<(Self, Opened), SecureStorageError> {
		let path = path.as_ref().to_path_buf();
		let (key, data, opened) = match std::fs::read_to_string(&path) {
			Err(e) if e.kind() == io::ErrorKind::NotFound => {
				(DataKey::create(passphrase, params)?, Map::new(), Opened::Created)
			}
			Err(e) => return Err(e.into()),
			Ok(text) => match serde_json::from_str::<Envelope>(&text).ok().filter(|e| e.format == FORMAT) {
				Some(envelope) => {
					let (key, json) = envelope.unseal(passphrase)?;
					(key, parse_object(&json)?, Opened::Unlocked)
				}
				None => (DataKey::create(passphrase, params)?, parse_object(&text)?, Opened::Migrated),
			},
		};
		let storage = Self { path, key: Mutex::new(key), data: Mutex::new(data.into_iter().collect()) };
		if opened != Opened::Unlocked {
			storage.save(&storage.data.lock().unwrap_or_else(|e| e.into_inner()))?;
		}
		Ok((storage, opened))
	}

	pub fn path(&self) -> &Path {
		&self.path
	}

	/// Whether `passphrase` is this file's. Runs scrypt.
	pub fn verify_passphrase(&self, passphrase: &str) -> bool {
		let key = self.key.lock().unwrap_or_else(|e| e.into_inner()).clone();
		key.verify(passphrase)
	}

	/// Protects the file with a new passphrase (and a new salt). Runs
	/// scrypt.
	pub fn change_passphrase(&self, passphrase: &str) -> Result<(), SecureStorageError> {
		let dek = self.key.lock().unwrap_or_else(|e| e.into_inner()).dek;
		let params = {
			let key = self.key.lock().unwrap_or_else(|e| e.into_inner());
			ScryptParams { n: key.kdf.n, r: key.kdf.r, p: key.kdf.p }
		};
		*self.key.lock().unwrap_or_else(|e| e.into_inner()) = DataKey::wrap(dek, passphrase, params)?;
		Ok(self.save(&self.data.lock().unwrap_or_else(|e| e.into_inner()))?)
	}

	fn save(&self, data: &BTreeMap<String, Value>) -> io::Result<()> {
		let json = serde_json::to_string(data)?;
		let envelope = self.key.lock().unwrap_or_else(|e| e.into_inner()).seal(&json);
		write_atomic(&self.path, &serde_json::to_string_pretty(&envelope)?)
	}

	fn update(&self, f: impl FnOnce(&mut BTreeMap<String, Value>)) -> io::Result<()> {
		let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
		f(&mut data);
		self.save(&data)
	}
}

impl Storage for EncryptedFileStorage {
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

	/// Made with Node's crypto as WingsuitEagle's profile-crypto.ts does,
	/// with N = 1024.
	const NODE_FILE: &str = r#"{"format":"linejs-profile+enc","version":1,"name":"default","kdf":{"alg":"scrypt","N":1024,"r":8,"p":1,"salt":"AwMDAwMDAwMDAwMDAwMDAw=="},"keys":[{"type":"passphrase","wrapped":"AQEBAQEBAQEBAQEBxQWHntil1n+Sii5CXI2RPbhDMZIp52MlPzB8p3Terei8Sa5sEg7LHFyfCZteYUWx"}],"data":"AgICAgICAgICAgICgTaHASoqxCuEhnUS7LkOQFcTCUz88SGqY7pey93Bsokg1cVu8KNYlCTYPkOdN3s/+5K2elmR"}"#;
	const FAST: ScryptParams = ScryptParams::INSECURE_FAST;

	fn temp(name: &str) -> PathBuf {
		let dir = std::env::temp_dir().join(format!("linejs-secure-{}-{name}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		dir.join("storage.json")
	}

	#[test]
	fn opens_a_file_node_sealed() {
		let path = temp("node");
		std::fs::write(&path, NODE_FILE).unwrap();
		assert_eq!(EncryptedFileStorage::state(&path).unwrap(), FileState::Encrypted);
		let (storage, opened) = EncryptedFileStorage::open(&path, "correct horse battery").unwrap();
		assert_eq!(opened, Opened::Unlocked);
		assert_eq!(storage.get_string("device").unwrap().as_deref(), Some("IOSIPAD"));
		assert!(storage.verify_passphrase("correct horse battery"));
		assert!(!storage.verify_passphrase("wrong horse battery"));
		let wrong = EncryptedFileStorage::open(&path, "wrong horse battery");
		assert!(matches!(wrong, Err(SecureStorageError::WrongPassphrase)));
	}

	#[test]
	fn migrates_a_plain_file_in_place() {
		let path = temp("migrate");
		std::fs::write(&path, r#"{"authToken":"secret-token-1","reqseq":{"talk":3}}"#).unwrap();
		assert_eq!(EncryptedFileStorage::state(&path).unwrap(), FileState::Plain);
		assert!(matches!(
			EncryptedFileStorage::open_with(&path, "short", FAST),
			Err(SecureStorageError::WeakPassphrase)
		));

		let (storage, opened) = EncryptedFileStorage::open_with(&path, "a long passphrase", FAST).unwrap();
		assert_eq!(opened, Opened::Migrated);
		let text = std::fs::read_to_string(&path).unwrap();
		// Base64 cannot hold "-": these never match by chance.
		assert!(!text.contains("secret-token-1") && !text.contains("authToken"), "nothing left in the clear");
		assert_eq!(EncryptedFileStorage::state(&path).unwrap(), FileState::Encrypted);

		storage.set("authToken", "secret-token-2".into()).unwrap();
		assert!(!std::fs::read_to_string(&path).unwrap().contains("secret-token-2"));
		let (again, opened) = EncryptedFileStorage::open(&path, "a long passphrase").unwrap();
		assert_eq!(opened, Opened::Unlocked);
		assert_eq!(again.get_string("authToken").unwrap().as_deref(), Some("secret-token-2"));
		assert_eq!(again.get("reqseq").unwrap(), Some(serde_json::json!({ "talk": 3 })));
	}

	#[test]
	fn creates_and_changes_the_passphrase() {
		let path = temp("create");
		assert_eq!(EncryptedFileStorage::state(&path).unwrap(), FileState::Missing);
		let (storage, opened) = EncryptedFileStorage::open_with(&path, "first passphrase", FAST).unwrap();
		assert_eq!(opened, Opened::Created);
		storage.set("device", "DESKTOPMAC".into()).unwrap();
		storage.change_passphrase("second passphrase").unwrap();
		assert!(matches!(
			EncryptedFileStorage::open(&path, "first passphrase"),
			Err(SecureStorageError::WrongPassphrase)
		));
		let (again, _) = EncryptedFileStorage::open(&path, "second passphrase").unwrap();
		assert_eq!(again.get_string("device").unwrap().as_deref(), Some("DESKTOPMAC"));
	}

	#[test]
	fn refuses_costly_parameters() {
		let path = temp("costly");
		std::fs::write(&path, NODE_FILE.replace("\"N\":1024", "\"N\":4194304")).unwrap();
		let opened = EncryptedFileStorage::open(&path, "correct horse battery");
		assert!(matches!(opened, Err(SecureStorageError::Damaged(_))));
	}
}
