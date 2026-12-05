//! TBinaryProtocol (strict, version 1).

use crate::reader::{MAX_DEPTH, Reader};
use crate::{DecodeError, Message, MessageType, Struct, TType, Value};

const VERSION_1: u32 = 0x8001_0000;
const VERSION_MASK: u32 = 0xffff_0000;

pub(crate) fn encode_message(msg: &Message) -> Vec<u8> {
	let mut out = Vec::with_capacity(64);
	out.extend_from_slice(&(VERSION_1 | msg.message_type as u32).to_be_bytes());
	write_bytes(&mut out, msg.name.as_bytes());
	out.extend_from_slice(&msg.seq_id.to_be_bytes());
	write_struct(&mut out, &msg.body);
	out
}

pub(crate) fn encode_struct(s: &Struct) -> Vec<u8> {
	let mut out = Vec::new();
	write_struct(&mut out, s);
	out
}

fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
	out.extend_from_slice(&(b.len() as i32).to_be_bytes());
	out.extend_from_slice(b);
}

fn write_struct(out: &mut Vec<u8>, s: &Struct) {
	for (id, value) in s.iter() {
		out.push(value.ttype() as u8);
		out.extend_from_slice(&id.to_be_bytes());
		write_value(out, value);
	}
	out.push(0);
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
	match value {
		Value::Bool(v) => out.push(u8::from(*v)),
		Value::Byte(v) => out.push(*v as u8),
		Value::I16(v) => out.extend_from_slice(&v.to_be_bytes()),
		Value::I32(v) => out.extend_from_slice(&v.to_be_bytes()),
		Value::I64(v) => out.extend_from_slice(&v.to_be_bytes()),
		Value::Double(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
		Value::Binary(v) => write_bytes(out, v),
		Value::Struct(s) => write_struct(out, s),
		Value::List { elem, items } | Value::Set { elem, items } => {
			out.push(*elem as u8);
			out.extend_from_slice(&(items.len() as i32).to_be_bytes());
			for item in items {
				write_value(out, item);
			}
		}
		Value::Map { key, value, entries } => {
			out.push(*key as u8);
			out.push(*value as u8);
			out.extend_from_slice(&(entries.len() as i32).to_be_bytes());
			for (k, v) in entries {
				write_value(out, k);
				write_value(out, v);
			}
		}
	}
}

pub(crate) fn decode_message(buf: &[u8]) -> Result<Message, DecodeError> {
	let mut r = Reader::new(buf);
	let first = i32::from_be_bytes(r.array()?);
	let (name, ty, seq_id);
	if first < 0 {
		let first = first as u32;
		if first & VERSION_MASK != VERSION_1 {
			return Err(DecodeError::BadMessage("unsupported binary protocol version"));
		}
		ty = (first & 0xff) as u8;
		name = read_name(&mut r)?;
		seq_id = i32::from_be_bytes(r.array()?);
	} else {
		// Old non-strict header: name first, then type and sequence id.
		let len = r.check_len(i64::from(first), 1)?;
		name = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| DecodeError::BadName)?;
		ty = r.u8()?;
		seq_id = i32::from_be_bytes(r.array()?);
	}
	let message_type = MessageType::from_u8(ty).ok_or(DecodeError::BadMessage("unknown message type"))?;
	let body = read_struct(&mut r, 0)?;
	Ok(Message { name, message_type, seq_id, body })
}

pub(crate) fn decode_struct(buf: &[u8]) -> Result<Struct, DecodeError> {
	read_struct(&mut Reader::new(buf), 0)
}

fn read_name(r: &mut Reader<'_>) -> Result<String, DecodeError> {
	let len = i32::from_be_bytes(r.array()?);
	let len = r.check_len(i64::from(len), 1)?;
	String::from_utf8(r.take(len)?.to_vec()).map_err(|_| DecodeError::BadName)
}

fn read_type(r: &mut Reader<'_>) -> Result<TType, DecodeError> {
	let offset = r.pos;
	let ty = r.u8()?;
	TType::from_u8(ty).ok_or(DecodeError::UnknownType { ty, offset })
}

fn read_struct(r: &mut Reader<'_>, depth: usize) -> Result<Struct, DecodeError> {
	if depth > MAX_DEPTH {
		return Err(DecodeError::TooDeep(MAX_DEPTH));
	}
	let mut s = Struct::new();
	loop {
		let offset = r.pos;
		let ty = r.u8()?;
		if ty == 0 {
			return Ok(s);
		}
		let ty = TType::from_u8(ty).ok_or(DecodeError::UnknownType { ty, offset })?;
		let id = i16::from_be_bytes(r.array()?);
		let value = read_value(r, ty, depth + 1)?;
		s.insert(id, value);
	}
}

fn read_value(r: &mut Reader<'_>, ty: TType, depth: usize) -> Result<Value, DecodeError> {
	if depth > MAX_DEPTH {
		return Err(DecodeError::TooDeep(MAX_DEPTH));
	}
	Ok(match ty {
		TType::Bool => Value::Bool(r.u8()? != 0),
		TType::Byte => Value::Byte(r.u8()? as i8),
		TType::I16 => Value::I16(i16::from_be_bytes(r.array()?)),
		TType::I32 => Value::I32(i32::from_be_bytes(r.array()?)),
		TType::I64 => Value::I64(i64::from_be_bytes(r.array()?)),
		TType::Double => Value::Double(f64::from_bits(u64::from_be_bytes(r.array()?))),
		TType::String => {
			let len = i32::from_be_bytes(r.array()?);
			let len = r.check_len(i64::from(len), 1)?;
			Value::Binary(r.take(len)?.to_vec())
		}
		TType::Struct => Value::Struct(read_struct(r, depth)?),
		TType::List | TType::Set => {
			let elem = read_type(r)?;
			let len = i32::from_be_bytes(r.array()?);
			let len = r.check_len(i64::from(len), 1)?;
			let mut items = Vec::with_capacity(len);
			for _ in 0..len {
				items.push(read_value(r, elem, depth + 1)?);
			}
			if ty == TType::List { Value::List { elem, items } } else { Value::Set { elem, items } }
		}
		TType::Map => {
			let key = read_type(r)?;
			let value = read_type(r)?;
			let len = i32::from_be_bytes(r.array()?);
			let len = r.check_len(i64::from(len), 2)?;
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
