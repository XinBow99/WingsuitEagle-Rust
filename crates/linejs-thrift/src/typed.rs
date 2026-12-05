//! Conversion between Rust types and dynamic [`Value`]s.
//!
//! Decoding is lenient, like linejs: a field whose wire type does not match
//! the schema is dropped instead of failing the whole struct, so a schema
//! that is slightly out of date still yields everything it can.

use std::collections::BTreeMap;

use crate::{Struct, TType, Value};

/// A type that maps to one Thrift wire value.
pub trait ThriftType: Sized {
	/// The wire type, used for container headers.
	const TTYPE: TType;
	fn to_value(&self) -> Value;
	/// `None` when the value has another wire type.
	fn from_value(value: &Value) -> Option<Self>;
}

/// A generated Thrift struct.
pub trait ThriftStruct: Sized {
	/// The name of the struct in the schema.
	const NAME: &'static str;
	fn to_struct(&self) -> Struct;
	fn from_struct(s: &Struct) -> Self;
}

impl ThriftType for bool {
	const TTYPE: TType = TType::Bool;
	fn to_value(&self) -> Value {
		Value::Bool(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		match value {
			Value::Bool(v) => Some(*v),
			// Some servers send booleans as bytes.
			Value::Byte(v) => Some(*v != 0),
			_ => None,
		}
	}
}

impl ThriftType for i8 {
	const TTYPE: TType = TType::Byte;
	fn to_value(&self) -> Value {
		Value::Byte(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		match value {
			Value::Byte(v) => Some(*v),
			_ => None,
		}
	}
}

impl ThriftType for i16 {
	const TTYPE: TType = TType::I16;
	fn to_value(&self) -> Value {
		Value::I16(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		match value {
			Value::Byte(v) => Some(i16::from(*v)),
			Value::I16(v) => Some(*v),
			_ => None,
		}
	}
}

impl ThriftType for i32 {
	const TTYPE: TType = TType::I32;
	fn to_value(&self) -> Value {
		Value::I32(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		value.as_i32()
	}
}

impl ThriftType for i64 {
	const TTYPE: TType = TType::I64;
	fn to_value(&self) -> Value {
		Value::I64(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		value.as_i64()
	}
}

impl ThriftType for f64 {
	const TTYPE: TType = TType::Double;
	fn to_value(&self) -> Value {
		Value::Double(*self)
	}
	fn from_value(value: &Value) -> Option<Self> {
		match value {
			Value::Double(v) => Some(*v),
			_ => None,
		}
	}
}

/// Thrift `string`. Bytes that are not UTF-8 are decoded lossily; fields the
/// schema marks as binary use `Vec<u8>` instead.
impl ThriftType for String {
	const TTYPE: TType = TType::String;
	fn to_value(&self) -> Value {
		Value::Binary(self.as_bytes().to_vec())
	}
	fn from_value(value: &Value) -> Option<Self> {
		match value {
			Value::Binary(v) => Some(String::from_utf8_lossy(v).into_owned()),
			_ => None,
		}
	}
}

/// Thrift `binary`.
impl ThriftType for Vec<u8> {
	const TTYPE: TType = TType::String;
	fn to_value(&self) -> Value {
		Value::Binary(self.clone())
	}
	fn from_value(value: &Value) -> Option<Self> {
		value.as_bytes().map(<[u8]>::to_vec)
	}
}

/// Thrift `list`. Decoding also accepts a set.
impl<T: ThriftType> ThriftType for Vec<T> {
	const TTYPE: TType = TType::List;
	fn to_value(&self) -> Value {
		Value::List { elem: T::TTYPE, items: self.iter().map(T::to_value).collect() }
	}
	fn from_value(value: &Value) -> Option<Self> {
		Some(value.as_items()?.iter().filter_map(T::from_value).collect())
	}
}

/// Thrift `map`.
impl<K: ThriftType + Ord, V: ThriftType> ThriftType for BTreeMap<K, V> {
	const TTYPE: TType = TType::Map;
	fn to_value(&self) -> Value {
		Value::Map {
			key: K::TTYPE,
			value: V::TTYPE,
			entries: self.iter().map(|(k, v)| (k.to_value(), v.to_value())).collect(),
		}
	}
	fn from_value(value: &Value) -> Option<Self> {
		Some(
			value
				.as_entries()?
				.iter()
				.filter_map(|(k, v)| Some((K::from_value(k)?, V::from_value(v)?)))
				.collect(),
		)
	}
}

impl<T: ThriftType> ThriftType for Box<T> {
	const TTYPE: TType = T::TTYPE;
	fn to_value(&self) -> Value {
		(**self).to_value()
	}
	fn from_value(value: &Value) -> Option<Self> {
		T::from_value(value).map(Box::new)
	}
}

/// Encodes a `Vec` as a Thrift `set` (the schema uses `Vec` for sets too).
pub fn set_to_value<T: ThriftType>(items: &[T]) -> Value {
	Value::Set { elem: T::TTYPE, items: items.iter().map(T::to_value).collect() }
}

/// Reads field `id` of `s` as `T`, or `None` if it is missing or mistyped.
pub fn get<T: ThriftType>(s: &Struct, id: i16) -> Option<T> {
	s.get(id).and_then(T::from_value)
}

/// Implements [`ThriftType`] for a type that implements [`ThriftStruct`].
#[macro_export]
macro_rules! impl_thrift_type_for_struct {
	($($ty:ty),* $(,)?) => {$(
		impl $crate::ThriftType for $ty {
			const TTYPE: $crate::TType = $crate::TType::Struct;
			fn to_value(&self) -> $crate::Value {
				$crate::Value::Struct($crate::ThriftStruct::to_struct(self))
			}
			fn from_value(value: &$crate::Value) -> ::core::option::Option<Self> {
				value.as_struct().map(<$ty as $crate::ThriftStruct>::from_struct)
			}
		}
	)*};
}
