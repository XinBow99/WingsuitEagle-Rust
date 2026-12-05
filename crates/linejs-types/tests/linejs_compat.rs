//! The generated structs must put the same bytes on the wire as linejs's
//! `LINEStruct` builders. Fixtures come from linejs
//! `writeThrift(LINEStruct.<method>_args({...}), "<method>", TCompactProtocol)`,
//! minus the extra trailing STOP byte linejs appends.

use std::collections::BTreeMap;

use linejs_thrift::{Message as ThriftMessage, Protocol, ThriftStruct};
use linejs_types::*;

fn hex(s: &str) -> Vec<u8> {
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn encode(method: &str, args: &impl ThriftStruct) -> Vec<u8> {
	Protocol::Compact.encode_message(&ThriftMessage::call(method, args.to_struct()))
}

fn linejs(fixture: &str) -> Vec<u8> {
	let mut b = hex(fixture);
	assert_eq!(b.pop(), Some(0));
	b
}

#[test]
fn send_message_args() {
	let args = sendMessage_args {
		seq: Some(3),
		message: Some(Message {
			to: Some("c0123456789abcdef0123456789abcdef".into()),
			created_time: Some(0),
			delivered_time: Some(0),
			has_content: Some(false),
			content_type: Some(ContentType::NONE),
			content_metadata: Some(BTreeMap::from([("a".into(), "b".into())])),
			session_id: Some(0),
			text: Some("hello".into()),
			related_message_id: Some("618946633287860670".into()),
			message_relation_type: Some(Pb1_EnumC13015h6::REPLY),
			related_message_service_code: Some(Pb1_E7::TALK),
			..Default::default()
		}),
	};
	let bytes = encode("sendMessage", &args);
	assert_eq!(
		bytes,
		linejs(
			"8221000b73656e644d65737361676515061c282163303132333435363738396162636465663031323334353637383961626364656636001600480568656c6c6f4215003b0188016101621300281236313839343636333332383738363036373015062502000000"
		)
	);
	// And back.
	let decoded = Protocol::Compact.decode_message(&bytes).unwrap();
	assert_eq!(sendMessage_args::from_struct(&decoded.body), args);
}

#[test]
fn sync_args() {
	let args = sync_args {
		request: Some(SyncRequest {
			last_revision: Some(5),
			count: Some(100),
			last_global_revision: Some(7),
			last_individual_revision: Some(9),
			..Default::default()
		}),
	};
	assert_eq!(encode("sync", &args), linejs("8221000473796e631c160a15c801160e1612000000"));
}

#[test]
fn get_chats_args() {
	let args = getChats_args {
		request: Some(GetChatsRequest {
			chat_mids: Some(vec!["c1".into(), "c2".into()]),
			with_members: Some(true),
			with_invitees: Some(false),
		}),
		sync_reason: Some(Pb1_V7::INTERNAL),
	};
	assert_eq!(encode("getChats", &args), linejs("8221000867657443686174731c1928026331026332111200150e0000"));
}

#[test]
fn unknown_enum_values_survive() {
	let op = Operation { r#type: Some(OpType::from_i32(9999)), ..Default::default() };
	let back = Operation::from_struct(&op.to_struct());
	assert_eq!(back.r#type, Some(OpType::Unknown(9999)));
	assert_eq!(OpType::RECEIVE_MESSAGE.to_string(), "RECEIVE_MESSAGE");
}

#[cfg(feature = "serde")]
#[test]
fn serde_uses_linejs_names() {
	let msg = Message {
		to: Some("u1".into()),
		content_type: Some(ContentType::IMAGE),
		to_type: Some(MIDType::Unknown(42)),
		..Default::default()
	};
	let json = serde_json::to_value(&msg).unwrap();
	assert_eq!(json, serde_json::json!({ "to": "u1", "contentType": "IMAGE", "toType": 42 }));
	let back: Message = serde_json::from_value(json).unwrap();
	assert_eq!(back, msg);
}
