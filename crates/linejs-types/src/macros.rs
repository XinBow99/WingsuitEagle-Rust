/// A generated Thrift enum.
pub trait ThriftEnum: Copy + Sized + 'static {
	const NAME: &'static str;
	fn to_i32(self) -> i32;
	fn from_i32(value: i32) -> Self;
	/// The schema name of the variant, or `None` for an unknown value.
	fn name(self) -> Option<&'static str>;
	fn from_name(name: &str) -> Option<Self>;
}

/// Defines a Thrift enum with an `Unknown(i32)` variant for values the
/// schema does not list.
#[macro_export]
#[doc(hidden)]
macro_rules! thrift_enum {
	($name:ident { $($variant:ident = $value:literal),* $(,)? }) => {
		#[doc = concat!("Thrift enum `", stringify!($name), "`.")]
		#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
		#[allow(non_camel_case_types)]
		pub enum $name {
			$($variant,)*
			/// A value this schema does not list.
			Unknown(i32),
		}

		impl $name {
			/// The wire value.
			pub fn to_i32(self) -> i32 {
				<Self as $crate::ThriftEnum>::to_i32(self)
			}
			/// The variant for a wire value; `Unknown` if the schema has none.
			pub fn from_i32(value: i32) -> Self {
				<Self as $crate::ThriftEnum>::from_i32(value)
			}
			/// The schema name of the variant, or `None` for `Unknown`.
			pub fn name(self) -> ::std::option::Option<&'static str> {
				<Self as $crate::ThriftEnum>::name(self)
			}
			pub fn from_name(name: &str) -> ::std::option::Option<Self> {
				<Self as $crate::ThriftEnum>::from_name(name)
			}
		}

		impl $crate::ThriftEnum for $name {
			const NAME: &'static str = stringify!($name);
			fn to_i32(self) -> i32 {
				match self {
					$(Self::$variant => $value,)*
					Self::Unknown(v) => v,
				}
			}
			fn from_i32(value: i32) -> Self {
				match value {
					$($value => Self::$variant,)*
					v => Self::Unknown(v),
				}
			}
			fn name(self) -> ::std::option::Option<&'static str> {
				match self {
					$(Self::$variant => ::std::option::Option::Some(stringify!($variant)),)*
					Self::Unknown(_) => ::std::option::Option::None,
				}
			}
			fn from_name(name: &str) -> ::std::option::Option<Self> {
				match name {
					$(stringify!($variant) => ::std::option::Option::Some(Self::$variant),)*
					_ => ::std::option::Option::None,
				}
			}
		}

		impl ::linejs_thrift::ThriftType for $name {
			const TTYPE: ::linejs_thrift::TType = ::linejs_thrift::TType::I32;
			fn to_value(&self) -> ::linejs_thrift::Value {
				::linejs_thrift::Value::I32($crate::ThriftEnum::to_i32(*self))
			}
			fn from_value(value: &::linejs_thrift::Value) -> ::std::option::Option<Self> {
				value.as_i32().map(<Self as $crate::ThriftEnum>::from_i32)
			}
		}

		impl ::std::fmt::Display for $name {
			fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
				$crate::macros::fmt_enum(*self, f)
			}
		}

		#[cfg(feature = "serde")]
		impl ::serde::Serialize for $name {
			fn serialize<S: ::serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {
				$crate::macros::serialize_enum(*self, s)
			}
		}

		#[cfg(feature = "serde")]
		impl<'de> ::serde::Deserialize<'de> for $name {
			fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {
				$crate::macros::deserialize_enum(d)
			}
		}
	};
}

/// Implements `Display` and `Error` for a generated exception struct.
#[macro_export]
#[doc(hidden)]
macro_rules! impl_exception {
	($name:ident) => {
		impl ::std::fmt::Display for $name {
			fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
				write!(f, "{}: {:?}", stringify!($name), self)
			}
		}
		impl ::std::error::Error for $name {}
	};
}

pub fn fmt_enum<E: ThriftEnum>(e: E, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
	match e.name() {
		Some(name) => f.write_str(name),
		None => write!(f, "{}({})", E::NAME, e.to_i32()),
	}
}

/// Enums serialize as their variant name, like linejs; unknown values
/// serialize as the number.
#[cfg(feature = "serde")]
pub fn serialize_enum<E: ThriftEnum, S: serde::Serializer>(e: E, s: S) -> Result<S::Ok, S::Error> {
	match e.name() {
		Some(name) => s.serialize_str(name),
		None => s.serialize_i32(e.to_i32()),
	}
}

/// Accepts a variant name or a number.
#[cfg(feature = "serde")]
pub fn deserialize_enum<'de, E: ThriftEnum, D: serde::Deserializer<'de>>(d: D) -> Result<E, D::Error> {
	use std::marker::PhantomData;

	struct Visitor<E>(PhantomData<E>);

	impl<E: ThriftEnum> serde::de::Visitor<'_> for Visitor<E> {
		type Value = E;

		fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
			write!(f, "a {} variant name or number", E::NAME)
		}

		fn visit_str<Er: serde::de::Error>(self, v: &str) -> Result<E, Er> {
			E::from_name(v).ok_or_else(|| Er::unknown_variant(v, &[]))
		}

		fn visit_i64<Er: serde::de::Error>(self, v: i64) -> Result<E, Er> {
			i32::try_from(v).map(E::from_i32).map_err(|_| Er::custom("enum value out of range"))
		}

		fn visit_u64<Er: serde::de::Error>(self, v: u64) -> Result<E, Er> {
			i32::try_from(v).map(E::from_i32).map_err(|_| Er::custom("enum value out of range"))
		}
	}

	d.deserialize_any(Visitor(PhantomData))
}
