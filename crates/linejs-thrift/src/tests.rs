use std::collections::BTreeMap;

use crate::*;

fn hex(s: &str) -> Vec<u8> {
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The struct linejs's `writeThrift` encoded to produce the fixtures below:
/// `[[8,1,7],[12,2,[...]]]`.
fn fixture_args() -> Struct {
	let message = Struct::new()
		.with(2, Value::string("u0123456789abcdef0123456789abcdef"))
		.with(3, Value::I32(0))
		.with(5, Value::I64(0))
		.with(14, Value::Bool(false))
		.with(15, Value::Bool(true))
		.with(16, Value::I32(0))
		.with(
			18,
			Value::Map {
				key: TType::String,
				value: TType::String,
				entries: vec![(Value::string("e2eeVersion"), Value::string("2"))],
			},
		)
		.with(20, Value::List { elem: TType::String, items: vec![Value::string("a"), Value::string("b")] })
		.with(21, Value::string("618946633287860670"))
		.with(30, Value::Double(1.5))
		.with(31, Value::I16(-300))
		.with(32, Value::Byte(-2))
		.with(33, Value::Set { elem: TType::I32, items: vec![Value::I32(1), Value::I32(2), Value::I32(3)] })
		.with(40, Value::I64(-5))
		.with(300, Value::I64(618_946_633_287_860_670));
	Struct::new().with(1, Value::I32(7)).with(2, Value::Struct(message))
}

// Produced by linejs `writeThrift(value, "sendMessage", TCompactProtocol)`.
// linejs appends one extra STOP byte after the argument struct; servers
// ignore it, and this crate does not write it.
const TS_COMPACT: &str = "8221000b73656e644d657373616765150e1c282175303132333435363738396162636465663031323334353637383961626364656615002600921115002b01880b6532656556657273696f6e0132292801610162181236313839343636333332383738363036373097000000000000f83f14d70413fe1a35020406760906d804fc86e0c0e0abf89611000000";
const TS_BINARY: &str = "800100010000000b73656e644d65737361676500000000080001000000070c00020b000200000021753031323334353637383961626364656630313233343536373839616263646566080003000000000a0005000000000000000002000e0002000f01080010000000000d00120b0b000000010000000b6532656556657273696f6e00000001320f00140b00000002000000016100000001620b00150000001236313839343636333332383738363036373004001e3ff800000000000006001ffed4030020fe0e002108000000030000000100000002000000030a0028fffffffffffffffb0a012c0896f0af040c01be000000";

fn without_extra_stop(mut b: Vec<u8>) -> Vec<u8> {
	assert_eq!(b.pop(), Some(0));
	b
}

#[test]
fn compact_matches_linejs() {
	let msg = Message::call("sendMessage", fixture_args());
	assert_eq!(Protocol::Compact.encode_message(&msg), without_extra_stop(hex(TS_COMPACT)));
}

#[test]
fn binary_matches_linejs() {
	let msg = Message::call("sendMessage", fixture_args());
	assert_eq!(Protocol::Binary.encode_message(&msg), without_extra_stop(hex(TS_BINARY)));
}

#[test]
fn empty_args_match_linejs() {
	let msg = Message::call("getProfile", Struct::new());
	assert_eq!(Protocol::Compact.encode_message(&msg), hex("8221000a67657450726f66696c6500"));
}

#[test]
fn decodes_linejs_output_with_trailing_stop() {
	for (proto, bytes) in [(Protocol::Compact, TS_COMPACT), (Protocol::Binary, TS_BINARY)] {
		let msg = proto.decode_message(&hex(bytes)).unwrap();
		assert_eq!(msg.name, "sendMessage");
		assert_eq!(msg.message_type, MessageType::Call);
		assert_eq!(msg.body, fixture_args());
	}
}

#[test]
fn round_trips_both_protocols() {
	let mut big = Struct::new();
	for i in 0..40 {
		big.insert(i * 3 - 20, Value::I64(i64::from(i) * -1_000_000_007));
	}
	big.insert(
		500,
		Value::List { elem: TType::Bool, items: (0..20).map(|i| Value::Bool(i % 3 == 0)).collect() },
	);
	big.insert(501, Value::Map { key: TType::I32, value: TType::Struct, entries: Vec::new() });
	big.insert(502, Value::I32(i32::MIN));
	big.insert(503, Value::I64(i64::MAX));
	big.insert(504, Value::Binary(vec![0xff, 0x00, 0x80]));
	for proto in [Protocol::Compact, Protocol::Binary] {
		let msg = Message {
			name: "x".into(),
			message_type: MessageType::Reply,
			seq_id: 123_456,
			body: big.clone(),
		};
		let decoded = proto.decode_message(&proto.encode_message(&msg)).unwrap();
		// An empty compact map loses its declared types on the wire.
		let mut expected = msg.clone();
		if proto == Protocol::Compact {
			expected
				.body
				.insert(501, Value::Map { key: TType::String, value: TType::String, entries: Vec::new() });
		}
		assert_eq!(decoded, expected, "{proto:?}");
		assert_eq!(proto.decode_struct(&proto.encode_struct(&big)).unwrap().len(), big.len());
	}
}

#[test]
fn rejects_truncated_and_hostile_input() {
	let bytes = hex(TS_COMPACT);
	for cut in 0..bytes.len() - 3 {
		assert!(Protocol::Compact.decode_message(&bytes[..cut]).is_err(), "cut at {cut}");
	}
	// A list header claiming 2^31 elements must not allocate.
	let hostile = [0x19, 0xf5, 0xff, 0xff, 0xff, 0xff, 0x07];
	assert!(matches!(Protocol::Compact.decode_struct(&hostile), Err(DecodeError::BadLength { .. })));
	// Deep nesting is refused instead of overflowing the stack.
	let mut deep = vec![0x1c; 10_000];
	deep.push(0);
	assert!(matches!(Protocol::Compact.decode_struct(&deep), Err(DecodeError::TooDeep(_))));
}

#[test]
fn typed_conversions() {
	let mut map = BTreeMap::new();
	map.insert("k".to_string(), 5i64);
	let v = map.to_value();
	assert_eq!(BTreeMap::<String, i64>::from_value(&v), Some(map));

	let list = vec!["a".to_string(), "b".to_string()];
	assert_eq!(Vec::<String>::from_value(&set_to_value(&list)), Some(list));
	assert_eq!(Vec::<u8>::from_value(&Value::Binary(vec![1, 2])), Some(vec![1, 2]));
	assert_eq!(i64::from_value(&Value::I32(-4)), Some(-4));
	assert_eq!(String::from_value(&Value::I32(1)), None);
}
