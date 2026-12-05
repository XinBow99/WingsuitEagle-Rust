use std::collections::BTreeMap;
use std::fmt;

/// A Thrift wire type, as numbered by the binary protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum TType {
	Bool = 2,
	Byte = 3,
	Double = 4,
	I16 = 6,
	I32 = 8,
	I64 = 10,
	/// `string` and `binary` share this wire type.
	String = 11,
	Struct = 12,
	Map = 13,
	Set = 14,
	List = 15,
}

impl TType {
	/// Maps a binary-protocol type id to a [`TType`]. `0` (STOP) and unknown
	/// ids return `None`.
	pub fn from_u8(id: u8) -> Option<Self> {
		Some(match id {
			2 => Self::Bool,
			3 => Self::Byte,
			4 => Self::Double,
			6 => Self::I16,
			8 => Self::I32,
			10 => Self::I64,
			11 => Self::String,
			12 => Self::Struct,
			13 => Self::Map,
			14 => Self::Set,
			15 => Self::List,
			_ => return None,
		})
	}
}

/// A struct as it appears on the wire: field id to value.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Struct {
	pub fields: BTreeMap<i16, Value>,
}

impl Struct {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn get(&self, id: i16) -> Option<&Value> {
		self.fields.get(&id)
	}

	pub fn insert(&mut self, id: i16, value: Value) -> Option<Value> {
		self.fields.insert(id, value)
	}

	pub fn remove(&mut self, id: i16) -> Option<Value> {
		self.fields.remove(&id)
	}

	/// Builder-style insert.
	pub fn with(mut self, id: i16, value: Value) -> Self {
		self.fields.insert(id, value);
		self
	}

	pub fn len(&self) -> usize {
		self.fields.len()
	}

	pub fn is_empty(&self) -> bool {
		self.fields.is_empty()
	}

	pub fn iter(&self) -> impl Iterator<Item = (i16, &Value)> {
		self.fields.iter().map(|(id, value)| (*id, value))
	}
}

impl FromIterator<(i16, Value)> for Struct {
	fn from_iter<I: IntoIterator<Item = (i16, Value)>>(iter: I) -> Self {
		Self { fields: iter.into_iter().collect() }
	}
}

/// A dynamically typed Thrift value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
	Bool(bool),
	Byte(i8),
	I16(i16),
	I32(i32),
	I64(i64),
	Double(f64),
	/// `string` or `binary`. Thrift does not distinguish them on the wire.
	Binary(Vec<u8>),
	Struct(Struct),
	List {
		elem: TType,
		items: Vec<Value>,
	},
	Set {
		elem: TType,
		items: Vec<Value>,
	},
	Map {
		key: TType,
		value: TType,
		entries: Vec<(Value, Value)>,
	},
}

impl Value {
	pub fn ttype(&self) -> TType {
		match self {
			Self::Bool(_) => TType::Bool,
			Self::Byte(_) => TType::Byte,
			Self::I16(_) => TType::I16,
			Self::I32(_) => TType::I32,
			Self::I64(_) => TType::I64,
			Self::Double(_) => TType::Double,
			Self::Binary(_) => TType::String,
			Self::Struct(_) => TType::Struct,
			Self::List { .. } => TType::List,
			Self::Set { .. } => TType::Set,
			Self::Map { .. } => TType::Map,
		}
	}

	pub fn string(s: impl Into<String>) -> Self {
		Self::Binary(s.into().into_bytes())
	}

	pub fn as_bool(&self) -> Option<bool> {
		match self {
			Self::Bool(v) => Some(*v),
			_ => None,
		}
	}

	pub fn as_i32(&self) -> Option<i32> {
		match self {
			Self::Byte(v) => Some(i32::from(*v)),
			Self::I16(v) => Some(i32::from(*v)),
			Self::I32(v) => Some(*v),
			_ => None,
		}
	}

	pub fn as_i64(&self) -> Option<i64> {
		match self {
			Self::I64(v) => Some(*v),
			other => other.as_i32().map(i64::from),
		}
	}

	pub fn as_bytes(&self) -> Option<&[u8]> {
		match self {
			Self::Binary(v) => Some(v),
			_ => None,
		}
	}

	/// The value as UTF-8 text, if it is a string that decodes cleanly.
	pub fn as_str(&self) -> Option<&str> {
		self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
	}

	pub fn as_struct(&self) -> Option<&Struct> {
		match self {
			Self::Struct(v) => Some(v),
			_ => None,
		}
	}

	/// Items of a list or a set.
	pub fn as_items(&self) -> Option<&[Value]> {
		match self {
			Self::List { items, .. } | Self::Set { items, .. } => Some(items),
			_ => None,
		}
	}

	pub fn as_entries(&self) -> Option<&[(Value, Value)]> {
		match self {
			Self::Map { entries, .. } => Some(entries),
			_ => None,
		}
	}
}

impl From<bool> for Value {
	fn from(v: bool) -> Self {
		Self::Bool(v)
	}
}
impl From<i8> for Value {
	fn from(v: i8) -> Self {
		Self::Byte(v)
	}
}
impl From<i16> for Value {
	fn from(v: i16) -> Self {
		Self::I16(v)
	}
}
impl From<i32> for Value {
	fn from(v: i32) -> Self {
		Self::I32(v)
	}
}
impl From<i64> for Value {
	fn from(v: i64) -> Self {
		Self::I64(v)
	}
}
impl From<f64> for Value {
	fn from(v: f64) -> Self {
		Self::Double(v)
	}
}
impl From<&str> for Value {
	fn from(v: &str) -> Self {
		Self::Binary(v.as_bytes().to_vec())
	}
}
impl From<String> for Value {
	fn from(v: String) -> Self {
		Self::Binary(v.into_bytes())
	}
}
impl From<Vec<u8>> for Value {
	fn from(v: Vec<u8>) -> Self {
		Self::Binary(v)
	}
}
impl From<Struct> for Value {
	fn from(v: Struct) -> Self {
		Self::Struct(v)
	}
}

impl fmt::Display for Value {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Bool(v) => write!(f, "{v}"),
			Self::Byte(v) => write!(f, "{v}"),
			Self::I16(v) => write!(f, "{v}"),
			Self::I32(v) => write!(f, "{v}"),
			Self::I64(v) => write!(f, "{v}"),
			Self::Double(v) => write!(f, "{v}"),
			Self::Binary(v) => match std::str::from_utf8(v) {
				Ok(s) => write!(f, "{s:?}"),
				Err(_) => write!(f, "<{} bytes>", v.len()),
			},
			Self::Struct(s) => {
				f.write_str("{")?;
				for (i, (id, v)) in s.iter().enumerate() {
					if i > 0 {
						f.write_str(", ")?;
					}
					write!(f, "{id}: {v}")?;
				}
				f.write_str("}")
			}
			Self::List { items, .. } | Self::Set { items, .. } => {
				f.write_str("[")?;
				for (i, v) in items.iter().enumerate() {
					if i > 0 {
						f.write_str(", ")?;
					}
					write!(f, "{v}")?;
				}
				f.write_str("]")
			}
			Self::Map { entries, .. } => {
				f.write_str("{")?;
				for (i, (k, v)) in entries.iter().enumerate() {
					if i > 0 {
						f.write_str(", ")?;
					}
					write!(f, "{k}: {v}")?;
				}
				f.write_str("}")
			}
		}
	}
}

#[cfg(feature = "serde")]
mod serde_impl {
	use serde::ser::{SerializeMap, SerializeSeq};
	use serde::{Serialize, Serializer};

	use super::{Struct, Value};

	/// Strings serialize as text when they are UTF-8, otherwise as a byte
	/// array; structs serialize as a map keyed by field id.
	impl Serialize for Value {
		fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
			match self {
				Self::Bool(v) => ser.serialize_bool(*v),
				Self::Byte(v) => ser.serialize_i8(*v),
				Self::I16(v) => ser.serialize_i16(*v),
				Self::I32(v) => ser.serialize_i32(*v),
				Self::I64(v) => ser.serialize_i64(*v),
				Self::Double(v) => ser.serialize_f64(*v),
				Self::Binary(v) => match std::str::from_utf8(v) {
					Ok(s) => ser.serialize_str(s),
					Err(_) => ser.collect_seq(v),
				},
				Self::Struct(s) => s.serialize(ser),
				Self::List { items, .. } | Self::Set { items, .. } => {
					let mut seq = ser.serialize_seq(Some(items.len()))?;
					for item in items {
						seq.serialize_element(item)?;
					}
					seq.end()
				}
				Self::Map { entries, .. } => {
					let mut map = ser.serialize_map(Some(entries.len()))?;
					for (k, v) in entries {
						map.serialize_entry(k, v)?;
					}
					map.end()
				}
			}
		}
	}

	impl Serialize for Struct {
		fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
			let mut map = ser.serialize_map(Some(self.fields.len()))?;
			for (id, v) in &self.fields {
				map.serialize_entry(id, v)?;
			}
			map.end()
		}
	}
}
