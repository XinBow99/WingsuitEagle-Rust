//! Thrift values and the binary and compact protocols, as LINE speaks them.
//!
//! ```
//! use linejs_thrift::{Message, MessageType, Protocol, Struct, Value};
//!
//! let body = Struct::new().with(1, Value::string("hello"));
//! let msg = Message::call("echo", body);
//! let bytes = Protocol::Compact.encode_message(&msg);
//! assert_eq!(Protocol::Compact.decode_message(&bytes).unwrap(), msg);
//! ```

mod binary;
mod compact;
mod error;
mod reader;
mod typed;
mod value;

pub use error::DecodeError;
pub use typed::{ThriftStruct, ThriftType, get, set_to_value};
pub use value::{Struct, TType, Value};

/// Thrift message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
	Call = 1,
	Reply = 2,
	Exception = 3,
	Oneway = 4,
}

impl MessageType {
	pub fn from_u8(n: u8) -> Option<Self> {
		Some(match n {
			1 => Self::Call,
			2 => Self::Reply,
			3 => Self::Exception,
			4 => Self::Oneway,
			_ => return None,
		})
	}
}

/// A Thrift RPC message: a header and the argument or result struct.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
	pub name: String,
	pub message_type: MessageType,
	pub seq_id: i32,
	pub body: Struct,
}

impl Message {
	/// A `CALL` with sequence id 0, which is what LINE clients send.
	pub fn call(name: impl Into<String>, args: Struct) -> Self {
		Self { name: name.into(), message_type: MessageType::Call, seq_id: 0, body: args }
	}
}

/// Wire protocol. linejs calls these 3 (binary) and 4 (compact).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
	Binary,
	Compact,
}

impl Protocol {
	pub fn encode_message(self, msg: &Message) -> Vec<u8> {
		match self {
			Self::Binary => binary::encode_message(msg),
			Self::Compact => compact::encode_message(msg),
		}
	}

	pub fn decode_message(self, buf: &[u8]) -> Result<Message, DecodeError> {
		match self {
			Self::Binary => binary::decode_message(buf),
			Self::Compact => compact::decode_message(buf),
		}
	}

	/// Encodes a bare struct, without a message header.
	pub fn encode_struct(self, s: &Struct) -> Vec<u8> {
		match self {
			Self::Binary => binary::encode_struct(s),
			Self::Compact => compact::encode_struct(s),
		}
	}

	/// Decodes a bare struct, without a message header.
	pub fn decode_struct(self, buf: &[u8]) -> Result<Struct, DecodeError> {
		match self {
			Self::Binary => binary::decode_struct(buf),
			Self::Compact => compact::decode_struct(buf),
		}
	}
}

#[cfg(test)]
mod tests;
