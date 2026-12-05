//! TCompactProtocol.

use crate::reader::{MAX_DEPTH, Reader};
use crate::{DecodeError, Message, MessageType, Struct, TType, Value};

const PROTOCOL_ID: u8 = 0x82;
const VERSION: u8 = 1;

const CT_BOOLEAN_TRUE: u8 = 1;
const CT_BOOLEAN_FALSE: u8 = 2;
const CT_BYTE: u8 = 3;
const CT_I16: u8 = 4;
const CT_I32: u8 = 5;
const CT_I64: u8 = 6;
const CT_DOUBLE: u8 = 7;
const CT_BINARY: u8 = 8;
const CT_LIST: u8 = 9;
const CT_SET: u8 = 10;
const CT_MAP: u8 = 11;
const CT_STRUCT: u8 = 12;

fn compact_type(ty: TType) -> u8 {
	match ty {
		TType::Bool => CT_BOOLEAN_TRUE,
		TType::Byte => CT_BYTE,
		TType::I16 => CT_I16,
		TType::I32 => CT_I32,
		TType::I64 => CT_I64,
		TType::Double => CT_DOUBLE,
		TType::String => CT_BINARY,
		TType::List => CT_LIST,
		TType::Set => CT_SET,
		TType::Map => CT_MAP,
		TType::Struct => CT_STRUCT,
	}
}

fn ttype(ct: u8, offset: usize) -> Result<TType, DecodeError> {
	Ok(match ct {
		CT_BOOLEAN_TRUE | CT_BOOLEAN_FALSE => TType::Bool,
		CT_BYTE => TType::Byte,
		CT_I16 => TType::I16,
		CT_I32 => TType::I32,
		CT_I64 => TType::I64,
		CT_DOUBLE => TType::Double,
		CT_BINARY => TType::String,
		CT_LIST => TType::List,
		CT_SET => TType::Set,
		CT_MAP => TType::Map,
		CT_STRUCT => TType::Struct,
		ty => return Err(DecodeError::UnknownType { ty, offset }),
	})
}

fn write_varint(out: &mut Vec<u8>, mut n: u64) {
	while n >= 0x80 {
		out.push((n as u8 & 0x7f) | 0x80);
		n >>= 7;
	}
	out.push(n as u8);
}

fn zigzag32(n: i32) -> u64 {
	u64::from(((n << 1) ^ (n >> 31)) as u32)
}

fn zigzag64(n: i64) -> u64 {
	((n << 1) ^ (n >> 63)) as u64
}

pub(crate) fn encode_message(msg: &Message) -> Vec<u8> {
	let mut out = Vec::with_capacity(64);
	out.push(PROTOCOL_ID);
	out.push(VERSION | ((msg.message_type as u8) << 5));
	write_varint(&mut out, u64::from(msg.seq_id as u32));
	write_varint(&mut out, msg.name.len() as u64);
	out.extend_from_slice(msg.name.as_bytes());
	write_struct(&mut out, &msg.body);
	out
}

pub(crate) fn encode_struct(s: &Struct) -> Vec<u8> {
	let mut out = Vec::new();
	write_struct(&mut out, s);
	out
}

fn write_struct(out: &mut Vec<u8>, s: &Struct) {
	let mut last_id: i16 = 0;
	for (id, value) in s.iter() {
		let ct = match value {
			Value::Bool(true) => CT_BOOLEAN_TRUE,
			Value::Bool(false) => CT_BOOLEAN_FALSE,
			other => compact_type(other.ttype()),
		};
		let delta = i32::from(id) - i32::from(last_id);
		if (1..=15).contains(&delta) {
			out.push(((delta as u8) << 4) | ct);
		} else {
			out.push(ct);
			write_varint(out, zigzag32(i32::from(id)));
		}
		last_id = id;
		// Booleans are carried entirely by the field header.
		if !matches!(value, Value::Bool(_)) {
			write_value(out, value);
		}
	}
	out.push(0);
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
	match value {
		Value::Bool(v) => out.push(if *v { CT_BOOLEAN_TRUE } else { CT_BOOLEAN_FALSE }),
		Value::Byte(v) => out.push(*v as u8),
		Value::I16(v) => write_varint(out, zigzag32(i32::from(*v))),
		Value::I32(v) => write_varint(out, zigzag32(*v)),
		Value::I64(v) => write_varint(out, zigzag64(*v)),
		Value::Double(v) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
		Value::Binary(v) => {
			write_varint(out, v.len() as u64);
			out.extend_from_slice(v);
		}
		Value::Struct(s) => write_struct(out, s),
		Value::List { elem, items } | Value::Set { elem, items } => {
			let ct = compact_type(*elem);
			if items.len() < 15 {
				out.push(((items.len() as u8) << 4) | ct);
			} else {
				out.push(0xf0 | ct);
				write_varint(out, items.len() as u64);
			}
			for item in items {
				write_value(out, item);
			}
		}
		Value::Map { key, value, entries } => {
			if entries.is_empty() {
				out.push(0);
				return;
			}
			write_varint(out, entries.len() as u64);
			out.push((compact_type(*key) << 4) | compact_type(*value));
			for (k, v) in entries {
				write_value(out, k);
				write_value(out, v);
			}
		}
	}
}

fn read_varint(r: &mut Reader<'_>) -> Result<u64, DecodeError> {
	let start = r.pos;
	let mut out = 0u64;
	for shift in (0..64).step_by(7) {
		let b = r.u8()?;
		out |= u64::from(b & 0x7f) << shift;
		if b & 0x80 == 0 {
			return Ok(out);
		}
	}
	Err(DecodeError::VarintOverflow(start))
}

fn read_i32(r: &mut Reader<'_>) -> Result<i32, DecodeError> {
	let n = read_varint(r)? as u32;
	Ok(((n >> 1) as i32) ^ -((n & 1) as i32))
}

fn read_i64(r: &mut Reader<'_>) -> Result<i64, DecodeError> {
	let n = read_varint(r)?;
	Ok(((n >> 1) as i64) ^ -((n & 1) as i64))
}

pub(crate) fn decode_message(buf: &[u8]) -> Result<Message, DecodeError> {
	let mut r = Reader::new(buf);
	if r.u8()? != PROTOCOL_ID {
		return Err(DecodeError::BadMessage("not a compact protocol message"));
	}
	let vt = r.u8()?;
	if vt & 0x1f != VERSION {
		return Err(DecodeError::BadMessage("unsupported compact protocol version"));
	}
	let message_type =
		MessageType::from_u8((vt >> 5) & 0x07).ok_or(DecodeError::BadMessage("unknown message type"))?;
	let seq_id = read_varint(&mut r)? as u32 as i32;
	let len = read_varint(&mut r)?;
	let len = r.check_len(i64::try_from(len).unwrap_or(i64::MAX), 1)?;
	let name = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| DecodeError::BadName)?;
	let body = read_struct(&mut r, 0)?;
	Ok(Message { name, message_type, seq_id, body })
}

pub(crate) fn decode_struct(buf: &[u8]) -> Result<Struct, DecodeError> {
	read_struct(&mut Reader::new(buf), 0)
}

fn read_struct(r: &mut Reader<'_>, depth: usize) -> Result<Struct, DecodeError> {
	if depth > MAX_DEPTH {
		return Err(DecodeError::TooDeep(MAX_DEPTH));
	}
	let mut s = Struct::new();
	let mut last_id: i16 = 0;
	loop {
		let offset = r.pos;
		let header = r.u8()?;
		if header == 0 {
			return Ok(s);
		}
		let ct = header & 0x0f;
		let delta = header >> 4;
		let id = if delta == 0 { read_i32(r)? as i16 } else { last_id.wrapping_add(i16::from(delta)) };
		last_id = id;
		let value = match ct {
			CT_BOOLEAN_TRUE => Value::Bool(true),
			CT_BOOLEAN_FALSE => Value::Bool(false),
			ct => read_value(r, ttype(ct, offset)?, depth + 1)?,
		};
		s.insert(id, value);
	}
}

fn read_value(r: &mut Reader<'_>, ty: TType, depth: usize) -> Result<Value, DecodeError> {
	if depth > MAX_DEPTH {
		return Err(DecodeError::TooDeep(MAX_DEPTH));
	}
	Ok(match ty {
		TType::Bool => Value::Bool(r.u8()? == CT_BOOLEAN_TRUE),
		TType::Byte => Value::Byte(r.u8()? as i8),
		TType::I16 => Value::I16(read_i32(r)? as i16),
		TType::I32 => Value::I32(read_i32(r)?),
		TType::I64 => Value::I64(read_i64(r)?),
		TType::Double => Value::Double(f64::from_bits(u64::from_le_bytes(r.array()?))),
		TType::String => {
			let len = read_varint(r)?;
			let len = r.check_len(i64::try_from(len).unwrap_or(i64::MAX), 1)?;
			Value::Binary(r.take(len)?.to_vec())
		}
		TType::Struct => Value::Struct(read_struct(r, depth)?),
		TType::List | TType::Set => {
			let offset = r.pos;
			let header = r.u8()?;
			let elem = ttype(header & 0x0f, offset)?;
			let mut len = u64::from(header >> 4);
			if len == 15 {
				len = read_varint(r)?;
			}
			let len = r.check_len(i64::try_from(len).unwrap_or(i64::MAX), 1)?;
			let mut items = Vec::with_capacity(len);
			for _ in 0..len {
				items.push(read_value(r, elem, depth + 1)?);
			}
			if ty == TType::List { Value::List { elem, items } } else { Value::Set { elem, items } }
		}
		TType::Map => {
			let len = read_varint(r)?;
			if len == 0 {
				// An empty map carries no key/value type byte.
				return Ok(Value::Map { key: TType::String, value: TType::String, entries: Vec::new() });
			}
			let len = r.check_len(i64::try_from(len).unwrap_or(i64::MAX), 2)?;
			let offset = r.pos;
			let kv = r.u8()?;
			let key = ttype(kv >> 4, offset)?;
			let value = ttype(kv & 0x0f, offset)?;
			let mut entries = Vec::with_capacity(len);
			for _ in 0..len {
				let k = read_value(r, key, depth + 1)?;
				let v = read_value(r, value, depth + 1)?;
				entries.push((k, v));
			}
			Value::Map { key, value, entries }
		}
	})
}
