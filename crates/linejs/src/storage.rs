//! Key-value storage for tokens and counters.
//!
//! [`FileStorage`] reads and writes the same JSON file format as linejs's
//! `FileStorage`, so a session can move between the two.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::Value;

pub trait Storage: Send + Sync {
	fn get(&self, key: &str) -> io::Result<Option<Value>>;
	fn set(&self, key: &str, value: Value) -> io::Result<()>;
	fn delete(&self, key: &str) -> io::Result<()>;

	fn get_string(&self, key: &str) -> io::Result<Option<String>> {
		Ok(self.get(key)?.and_then(|v| v.as_str().map(String::from)))
	}
}

/// Shared storage: keep a handle (for example to an
/// [`EncryptedFileStorage`](crate::EncryptedFileStorage), to check its
/// passphrase later) while the client uses it.
impl<T: Storage + ?Sized> Storage for Arc<T> {
	fn get(&self, key: &str) -> io::Result<Option<Value>> {
		(**self).get(key)
	}

	fn set(&self, key: &str, value: Value) -> io::Result<()> {
		(**self).set(key, value)
	}

	fn delete(&self, key: &str) -> io::Result<()> {
		(**self).delete(key)
	}
}

/// Storage that lives as long as the process.
#[derive(Debug, Default)]
pub struct MemoryStorage {
	data: Mutex<BTreeMap<String, Value>>,
}

impl MemoryStorage {
	pub fn new() -> Self {
		Self::default()
	}
}

impl Storage for MemoryStorage {
	fn get(&self, key: &str) -> io::Result<Option<Value>> {
		Ok(self.data.lock().unwrap_or_else(|e| e.into_inner()).get(key).cloned())
	}

	fn set(&self, key: &str, value: Value) -> io::Result<()> {
		self.data.lock().unwrap_or_else(|e| e.into_inner()).insert(key.to_string(), value);
		Ok(())
	}

	fn delete(&self, key: &str) -> io::Result<()> {
		self.data.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
		Ok(())
	}
}

/// A JSON object in a file, rewritten on every change.
#[derive(Debug)]
pub struct FileStorage {
	path: PathBuf,
	lock: Mutex<()>,
}

impl FileStorage {
	/// Opens `path`, creating it with `{}` if it does not exist.
	pub fn new(path: impl AsRef<Path>) -> io::Result<Self> {
		let path = path.as_ref().to_path_buf();
		if !path.exists() {
			std::fs::write(&path, "{}")?;
		}
		Ok(Self { path, lock: Mutex::new(()) })
	}

	fn read(&self) -> io::Result<serde_json::Map<String, Value>> {
		let text = std::fs::read_to_string(&self.path)?;
		if text.trim().is_empty() {
			return Ok(serde_json::Map::new());
		}
		serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
	}

	fn update(&self, f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> io::Result<()> {
		let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
		let mut data = self.read()?;
		f(&mut data);
		// Write a sibling file and rename it over, so a crash cannot leave a
		// half-written session behind.
		let tmp = self.path.with_extension("json.tmp");
		std::fs::write(&tmp, serde_json::to_string(&data)?)?;
		std::fs::rename(&tmp, &self.path)
	}
}

impl Storage for FileStorage {
	fn get(&self, key: &str) -> io::Result<Option<Value>> {
		let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
		Ok(self.read()?.remove(key))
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

	#[test]
	fn file_storage_round_trip() {
		let dir = std::env::temp_dir().join(format!("linejs-storage-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("s.json");
		let _ = std::fs::remove_file(&path);
		let s = FileStorage::new(&path).unwrap();
		s.set("refreshToken", "r".into()).unwrap();
		s.set("expire", 5.into()).unwrap();
		assert_eq!(s.get_string("refreshToken").unwrap().as_deref(), Some("r"));
		s.delete("refreshToken").unwrap();
		assert_eq!(s.get("refreshToken").unwrap(), None);
		assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"expire":5}"#);
		std::fs::remove_dir_all(&dir).unwrap();
	}
}
