//! E2EE end to end, against a fake server that also plays Bob, the other
//! side of each chat. Bob's side is written here from linejs's formulas.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use common::{Response, Server, profile};
use linejs::thrift::{TType, ThriftStruct, Value};
use linejs::types::{
	ContentType, E2EENegotiationResult, ErrorCode, Location, MIDType, Message, Pb1_C13097n4, Pb1_U3,
	TalkException, registerE2EEGroupKey_args, sendMessage_args,
};
use linejs::{E2EEKeyPair, MediaKind, SendMessage, UploadMedia};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret, x25519};

const ME: &str = "u1";
const BOB: &str = "u_bob";
const GROUP: &str = "c_group";

fn pair(key_id: i32, seed: u8) -> E2EEKeyPair {
	let private_key = [seed; 32];
	let public_key = *PublicKey::from(&StaticSecret::from(private_key)).as_bytes();
	E2EEKeyPair { key_id, private_key, public_key }
}

fn alice() -> E2EEKeyPair {
	pair(3, 1)
}
fn bob() -> E2EEKeyPair {
	pair(5, 2)
}
/// A clamped group key.
fn group_key(seed: u8) -> [u8; 32] {
	let mut k = [seed; 32];
	k[0] &= 248;
	k[31] = (k[31] & 127) | 64;
	k
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
	parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().into()
}

fn aad(to: &str, from: &str, sid: i32, rid: i32, ct: i32) -> Vec<u8> {
	let mut a = [to.as_bytes(), from.as_bytes()].concat();
	for n in [sid, rid, 2, ct] {
		a.extend_from_slice(&n.to_be_bytes());
	}
	a
}

fn key_id(chunk: &[u8]) -> i32 {
	i32::from_be_bytes(chunk.try_into().unwrap())
}

/// Bob's side: encrypts a v2 message.
fn seal(shared: &[u8; 32], to: &str, from: &str, sid: i32, rid: i32, ct: i32, json: &str) -> Vec<Vec<u8>> {
	let salt = [7u8; 16];
	let nonce = [9u8; 12];
	let key = sha(&[shared, &salt, b"Key"]);
	let sealed = Aes256Gcm::new(&key.into())
		.encrypt(
			Nonce::from_slice(&nonce),
			Payload { msg: json.as_bytes(), aad: &aad(to, from, sid, rid, ct) },
		)
		.unwrap();
	vec![salt.to_vec(), sealed, nonce.to_vec(), sid.to_be_bytes().to_vec(), rid.to_be_bytes().to_vec()]
}

/// Bob's side: decrypts a v2 message.
fn open(shared: &[u8; 32], to: &str, from: &str, ct: i32, chunks: &[Vec<u8>]) -> serde_json::Value {
	let key = sha(&[shared, &chunks[0], b"Key"]);
	let aad = aad(to, from, key_id(&chunks[3]), key_id(&chunks[4]), ct);
	let plain = Aes256Gcm::new(&key.into())
		.decrypt(Nonce::from_slice(&chunks[2]), Payload { msg: &chunks[1], aad: &aad })
		.expect("bob can decrypt");
	serde_json::from_slice(&plain).unwrap()
}

/// A group key sealed to `receiver` by `creator`, as the server hands it out.
fn wrap(creator: &E2EEKeyPair, receiver: &E2EEKeyPair, group: &[u8; 32], group_key_id: i32) -> Value {
	let shared = x25519(creator.private_key, receiver.public_key);
	let iv = sha(&[&shared, b"IV"]);
	let iv: [u8; 16] = std::array::from_fn(|i| iv[i] ^ iv[16 + i]);
	let sealed = cbc::Encryptor::<Aes256>::new(&sha(&[&shared, b"Key"]).into(), &iv.into())
		.encrypt_padded_vec_mut::<Pkcs7>(group);
	let info = Pb1_U3 {
		key_version: Some(2),
		group_key_id: Some(group_key_id),
		creator: Some(BOB.into()),
		creator_key_id: Some(creator.key_id),
		receiver: Some(ME.into()),
		receiver_key_id: Some(receiver.key_id),
		..Default::default()
	};
	// Binary on the wire, though the schema says string.
	Value::Struct(info.to_struct().with(7, Value::Binary(sealed)))
}

fn key_value(key: &E2EEKeyPair) -> Value {
	Value::Struct(
		Pb1_C13097n4 {
			version: Some(1),
			key_id: Some(key.key_id),
			key_data: Some(key.public_key.to_vec()),
			..Default::default()
		}
		.to_struct(),
	)
}

fn negotiated(key: &E2EEKeyPair) -> Response {
	Response::ok(Value::Struct(
		E2EENegotiationResult {
			public_key: Some(Pb1_C13097n4 {
				key_id: Some(key.key_id),
				key_data: Some(key.public_key.to_vec()),
				..Default::default()
			}),
			spec_version: Some(2),
			..Default::default()
		}
		.to_struct(),
	))
}

fn talk_error(code: ErrorCode) -> Response {
	Response::exception(
		TalkException { code: Some(code), reason: Some("x".into()), ..Default::default() }.to_struct(),
	)
}

fn sent(req: &common::Request) -> Message {
	sendMessage_args::from_struct(&req.call.body).message.unwrap()
}

fn echo(message: Message) -> Response {
	Response::ok(Value::Struct(Message { id: Some("m1".into()), ..message }.to_struct()))
}

async fn logged_in(server: &Server) -> linejs::Client {
	let client = server.client();
	alice().store(client.storage(), &1.into()).unwrap();
	client.login_with_token("legacy-opaque-token").await.unwrap();
	client
}

#[tokio::test]
async fn one_to_one_retries_encrypted_and_decrypts_both_ways() {
	let sent_chunks = Arc::new(Mutex::new(None));
	let captured = sent_chunks.clone();
	let server = Server::start(move |req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&alice())] })
		}
		"negotiateE2EEPublicKey" => negotiated(&bob()),
		"sendMessage" => {
			let msg = sent(req);
			let Some(chunks) = msg.chunks.clone() else {
				// Bob's chat has Letter Sealing on.
				assert_eq!(msg.text.as_deref(), Some("secret"));
				return talk_error(ErrorCode::E2EE_RETRY_ENCRYPT);
			};
			assert_eq!(msg.text, None);
			let meta = msg.content_metadata.clone().unwrap();
			assert_eq!(meta["e2eeVersion"], "2");
			assert_eq!(meta["contentType"], "0");
			assert_eq!(meta["e2eeMark"], "2");
			assert_eq!(msg.related_message_id.as_deref(), Some("m0"));
			assert_eq!((key_id(&chunks[3]), key_id(&chunks[4])), (3, 5));
			let shared = x25519(bob().private_key, alice().public_key);
			assert_eq!(open(&shared, BOB, ME, 0, &chunks)["text"], "secret");
			*captured.lock().unwrap() = Some(chunks);
			echo(msg)
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = logged_in(&server).await;

	client.talk().send_message(SendMessage::text(BOB, "secret").reply_to("m0")).await.unwrap();
	assert_eq!(
		server.calls(),
		["getProfile", "sendMessage", "getE2EEPublicKeys", "negotiateE2EEPublicKey", "sendMessage"]
	);
	// The account key is now saved for the account, as linejs does.
	assert!(client.storage().get_string("e2eeKeys:u1").unwrap().is_some());

	// Bob's message to us, with metadata besides the text.
	let shared = x25519(bob().private_key, alice().public_key);
	let mut incoming = Message {
		from: Some(BOB.into()),
		to: Some(ME.into()),
		to_type: Some(MIDType::USER),
		content_type: Some(ContentType::NONE),
		content_metadata: Some(BTreeMap::from([("e2eeVersion".into(), "2".into())])),
		chunks: Some(seal(&shared, ME, BOB, 5, 3, 0, r#"{"text":"hi alice","sticon":{"a":1}}"#)),
		..Default::default()
	};
	client.e2ee().decrypt_message(&mut incoming).await.unwrap();
	assert_eq!(incoming.text.as_deref(), Some("hi alice"));
	assert_eq!(incoming.content_metadata.unwrap()["sticon"], r#"{"a":1}"#);

	// Our own message, synced back from another device.
	let mut own = Message {
		from: Some(ME.into()),
		to: Some(BOB.into()),
		to_type: Some(MIDType::USER),
		content_type: Some(ContentType::NONE),
		chunks: sent_chunks.lock().unwrap().clone(),
		..Default::default()
	};
	client.e2ee().decrypt_message(&mut own).await.unwrap();
	assert_eq!(own.text.as_deref(), Some("secret"));
	// Both reads used cached keys.
	assert_eq!(server.calls().len(), 5);
}

#[tokio::test]
async fn group_messages_use_each_key_generation() {
	let (g11, g12) = (group_key(0x11), group_key(0x12));
	let server = Server::start(move |req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&alice())] })
		}
		"getLastE2EEGroupSharedKey" => Response::ok(wrap(&bob(), &alice(), &g11, 11)),
		"getE2EEGroupSharedKey" => {
			assert_eq!(req.call.body.get(4).and_then(Value::as_i32), Some(12));
			Response::ok(wrap(&bob(), &alice(), &g12, 12))
		}
		"negotiateE2EEPublicKey" => negotiated(&bob()),
		"sendMessage" => {
			let msg = sent(req);
			let chunks = msg.chunks.clone().expect("encrypted");
			assert_eq!(msg.content_type, Some(ContentType::LOCATION));
			assert_eq!(msg.content_metadata.as_ref().unwrap()["contentType"], "15");
			assert_eq!((key_id(&chunks[3]), key_id(&chunks[4])), (3, 11));
			// Members decrypt with the group key and the sender's public key.
			let payload = open(&x25519(g11, alice().public_key), GROUP, ME, 15, &chunks);
			assert_eq!(payload["location"]["title"], "Tokyo");
			echo(msg)
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = logged_in(&server).await;

	let tokyo = Location {
		title: Some("Tokyo".into()),
		latitude: Some(35.68),
		longitude: Some(139.76),
		..Default::default()
	};
	client.talk().send_message(SendMessage::location(GROUP, tokyo).e2ee(true)).await.unwrap();

	let message = |rid: i32, group: &[u8; 32], text: &str| Message {
		from: Some(BOB.into()),
		to: Some(GROUP.into()),
		to_type: Some(MIDType::GROUP),
		content_type: Some(ContentType::NONE),
		chunks: Some(seal(&x25519(*group, bob().public_key), GROUP, BOB, 5, rid, 0, text)),
		..Default::default()
	};
	let mut current = message(11, &g11, r#"{"text":"current"}"#);
	client.e2ee().decrypt_message(&mut current).await.unwrap();
	assert_eq!(current.text.as_deref(), Some("current"));
	// A message under the next generation fetches that key.
	let mut next = message(12, &g12, r#"{"text":"next"}"#);
	client.e2ee().decrypt_message(&mut next).await.unwrap();
	assert_eq!(next.text.as_deref(), Some("next"));

	assert_eq!(
		server.calls(),
		[
			"getProfile",
			"getE2EEPublicKeys",
			"getLastE2EEGroupSharedKey",
			"negotiateE2EEPublicKey",
			"sendMessage",
			"getE2EEGroupSharedKey",
		]
	);
	let stored = client.storage().get_string("e2eeGroupKeys:c_group:12").unwrap().unwrap();
	assert!(stored.contains(r#""keyId":12"#), "{stored}");
}

#[tokio::test]
async fn registers_a_group_key_when_the_group_has_none() {
	let registered = Arc::new(Mutex::new(None));
	let captured = registered.clone();
	let server = Server::start(move |req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&alice())] })
		}
		"getLastE2EEGroupSharedKey" => talk_error(ErrorCode::NOT_FOUND),
		"getLastE2EEPublicKeys" => Response::ok(Value::Map {
			key: TType::String,
			value: TType::Struct,
			entries: vec![(Value::string(ME), key_value(&alice())), (Value::string(BOB), key_value(&bob()))],
		}),
		"registerE2EEGroupKey" => {
			let args = registerE2EEGroupKey_args::from_struct(&req.call.body);
			assert_eq!(args.key_version, Some(1));
			assert_eq!(args.members.as_deref(), Some(&[ME.to_string(), BOB.to_string()][..]));
			assert_eq!(args.key_ids.as_deref(), Some(&[3, 5][..]));
			// Bob opens his copy of the new key.
			let shared = x25519(bob().private_key, alice().public_key);
			let iv = sha(&[&shared, b"IV"]);
			let iv: [u8; 16] = std::array::from_fn(|i| iv[i] ^ iv[16 + i]);
			let key = cbc::Decryptor::<Aes256>::new(&sha(&[&shared, b"Key"]).into(), &iv.into())
				.decrypt_padded_vec_mut::<Pkcs7>(&args.encrypted_shared_keys.unwrap()[1])
				.unwrap();
			let key: [u8; 32] = key.try_into().unwrap();
			assert_eq!((key[0] & 7, key[31] & 192), (0, 64), "clamped");
			*captured.lock().unwrap() = Some(key);
			Response::ok(Value::Struct(Pb1_U3 { group_key_id: Some(1), ..Default::default() }.to_struct()))
		}
		"sendMessage" => {
			let msg = sent(req);
			let group = captured.lock().unwrap().unwrap();
			let payload =
				open(&x25519(group, alice().public_key), GROUP, ME, 0, msg.chunks.as_ref().unwrap());
			assert_eq!(payload["text"], "first");
			echo(msg)
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = logged_in(&server).await;
	client.talk().send_message(SendMessage::text(GROUP, "first").e2ee(true)).await.unwrap();
	assert!(registered.lock().unwrap().is_some());
	assert!(client.storage().get_string("e2eeGroupKeys:c_group:1").unwrap().is_some());
}

#[tokio::test]
async fn reports_missing_keys_and_peers_without_e2ee() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&bob())] })
		}
		"negotiateE2EEPublicKey" => Response::ok(Value::Struct(
			E2EENegotiationResult { spec_version: Some(-1), ..Default::default() }.to_struct(),
		)),
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = server.client();
	client.login_with_token("t").await.unwrap();
	// Nothing stored, and the server's key 5 is not stored here.
	let err = client.e2ee().encrypt_text(BOB, "x").await.unwrap_err();
	assert!(err.to_string().contains("no E2EE key stored"), "{err}");

	// The account key saved under the mid, as linejs saves it.
	let saved = serde_json::json!({
		"keyId": 3,
		"privKey": base64_encode(&alice().private_key),
		"pubKey": base64_encode(&alice().public_key),
	});
	client.storage().set("e2eeKeys:u1", serde_json::to_string(&saved).unwrap().into()).unwrap();
	let err = client.e2ee().encrypt_text(BOB, "x").await.unwrap_err();
	assert!(err.to_string().contains("does not support E2EE"), "{err}");
}

fn base64_encode(bytes: &[u8]) -> String {
	use base64::Engine as _;
	base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[tokio::test]
async fn registers_a_key_pair_on_request() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"registerE2EEPublicKey" => {
			let key = Pb1_C13097n4::from_struct(req.call.body.get(2).and_then(Value::as_struct).unwrap());
			assert_eq!((key.version, key.key_id), (Some(1), Some(0)));
			assert_eq!(key.key_data.map(|d| d.len()), Some(32));
			Response::ok(Value::Struct(Pb1_C13097n4 { key_id: Some(8), ..Default::default() }.to_struct()))
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = server.client();
	client.login_with_token("t").await.unwrap();
	let key = client.e2ee().register_key_pair().await.unwrap();
	assert_eq!(key.key_id, 8);
	assert!(key.is_consistent());
	assert_eq!(client.e2ee().self_key_by_id(8).unwrap(), Some(key.clone()));
	// It is the current key now, without asking the server.
	assert_eq!(client.e2ee().self_key().await.unwrap(), key);
	assert_eq!(server.calls(), ["getProfile", "registerE2EEPublicKey"]);
}

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// The media server: stores uploads under `OID1` and serves them back.
fn media_server(objects: &Objects, req: &common::Request) -> Response {
	assert_eq!(req.headers["x-line-access"], "legacy-opaque-token");
	let name = req.path.rsplit('/').next().unwrap().to_string();
	if req.method == "GET" {
		assert!(req.headers.contains_key("x-talk-meta"));
		return match objects.lock().unwrap().get(&name) {
			Some(data) => Response::media(200, None, data.clone()),
			None => Response::media(404, None, b"<html>expired</html>".to_vec()),
		};
	}
	use base64::Engine as _;
	let params = base64::engine::general_purpose::STANDARD.decode(&req.headers["x-obs-params"]).unwrap();
	let params: serde_json::Value = serde_json::from_slice(&params).unwrap();
	assert_eq!((params["type"].as_str(), params["ver"].as_str()), (Some("file"), Some("2.0")));
	// The media is named by a temporary id until the server gives it one.
	let key = if name.starts_with("reqid-") { "OID1".to_string() } else { name.clone() };
	objects.lock().unwrap().insert(key, req.body.clone());
	objects.lock().unwrap().insert(format!("params:{name}"), params.to_string().into_bytes());
	objects
		.lock()
		.unwrap()
		.insert(format!("content-type:{name}"), req.headers["content-type"].clone().into_bytes());
	Response::media(201, Some("OID1"), Vec::new())
}

fn obs_paths(server: &Server) -> Vec<String> {
	server
		.requests()
		.into_iter()
		.filter(|r| r.call.name == common::OBS_CALL)
		.map(|r| format!("{} {}", r.method, r.path))
		.collect()
}

#[tokio::test]
async fn sends_and_downloads_an_e2ee_image() {
	let objects: Objects = Arc::default();
	let store = objects.clone();
	let server = Server::start(move |req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&alice())] })
		}
		"negotiateE2EEPublicKey" => negotiated(&bob()),
		common::OBS_CALL => media_server(&store, req),
		"sendMessage" => {
			let msg = sent(req);
			assert_eq!(msg.content_type, Some(ContentType::IMAGE));
			let meta = msg.content_metadata.clone().unwrap();
			let size = store.lock().unwrap()["OID1"].len();
			assert_eq!((meta["SID"].as_str(), meta["OID"].as_str()), ("emi", "OID1"));
			assert_eq!(meta["FILE_SIZE"], size.to_string());
			assert_eq!(meta["e2eeVersion"], "2");
			assert_eq!(
				meta["MEDIA_CONTENT_INFO"],
				format!(r#"{{"category":"original","fileSize":{size},"extension":"jpg","animated":false}}"#)
			);
			assert!(!meta.contains_key("contentType"));
			// Bob reads the key material; image is content type 1 in the AAD.
			let payload = open(
				&x25519(bob().private_key, alice().public_key),
				BOB,
				ME,
				1,
				msg.chunks.as_ref().unwrap(),
			);
			assert_eq!(payload["fileName"], "cat.jpg");
			assert_eq!(payload["keyMaterial"].as_str().map(str::len), Some(44));
			echo(msg)
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = logged_in(&server).await;

	let picture: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
	let upload = UploadMedia::new(BOB, MediaKind::Image, picture.clone()).file_name("cat.jpg");
	let mut message = client.obs().send_media(upload).await.unwrap();
	let paths = obs_paths(&server);
	assert_eq!(paths.len(), 2, "{paths:?}");
	assert!(paths[0].starts_with("POST /r/talk/emi/reqid-"), "{paths:?}");
	assert_eq!(paths[1], "POST /r/talk/emi/OID1__ud-preview");
	{
		let objects = objects.lock().unwrap();
		assert_ne!(objects["OID1"], picture, "uploaded encrypted");
		// Without a preview, the image is its own.
		assert_eq!(objects["OID1__ud-preview"], objects["OID1"]);
		let reqid = paths[0].rsplit('/').next().unwrap();
		assert_eq!(objects[&format!("content-type:{reqid}")], b"application/octet-stream");
	}

	// The message as it syncs back: ours, to Bob.
	message.from = Some(ME.into());
	let file = client.obs().download_media(&message).await.unwrap().unwrap();
	assert_eq!(file.file_name, "cat.jpg");
	assert_eq!(file.data, picture);
	assert_eq!(obs_paths(&server).last().unwrap(), "GET /r/talk/emi/OID1");

	// An expired object is an error that names no URL.
	objects.lock().unwrap().remove("OID1");
	let err = client.obs().download_media(&message).await.unwrap_err();
	assert_eq!(err.to_string(), "media server: download failed: HTTP 404");
	// A plain message has nothing to download.
	assert_eq!(client.obs().download_media(&Message::default()).await.unwrap(), None);
}

#[tokio::test]
async fn sends_videos_with_chunk_tags_and_hashes() {
	let objects: Objects = Arc::default();
	let store = objects.clone();
	let server = Server::start(move |req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Alice")),
		"getE2EEPublicKeys" => {
			Response::ok(Value::List { elem: TType::Struct, items: vec![key_value(&alice())] })
		}
		"negotiateE2EEPublicKey" => negotiated(&bob()),
		common::OBS_CALL => media_server(&store, req),
		"sendMessage" => {
			let msg = sent(req);
			assert_eq!(msg.content_type, Some(ContentType::VIDEO));
			let meta = msg.content_metadata.clone().unwrap();
			let size = store.lock().unwrap()["OID1"].len();
			// Counted without the tag.
			assert_eq!(meta["FILE_SIZE"], (size - 32).to_string());
			assert_eq!(
				(meta["SID"].as_str(), meta["e2eeMark"].as_str(), meta["contentType"].as_str()),
				("emv", "2", "2")
			);
			assert_eq!(meta["DURATION"], "1500");
			assert!(!meta.contains_key("MEDIA_CONTENT_INFO"));
			let payload = open(
				&x25519(bob().private_key, alice().public_key),
				BOB,
				ME,
				2,
				msg.chunks.as_ref().unwrap(),
			);
			assert_eq!(payload["fileName"], "clip.mp4");
			echo(msg)
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = logged_in(&server).await;

	let video: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
	let upload =
		UploadMedia::new(BOB, MediaKind::Video, video.clone()).file_name("clip.mp4").duration_ms(1500);
	let mut message = client.obs().send_media(upload).await.unwrap();

	let paths = obs_paths(&server);
	assert_eq!(paths.len(), 2, "{paths:?}");
	assert_eq!(paths[1], "POST /r/talk/emv/OID1__ud-hash");
	{
		let objects = objects.lock().unwrap();
		let reqid = paths[0].rsplit('/').next().unwrap();
		// Stored under its name and type, for streaming.
		assert_eq!(objects[&format!("content-type:{reqid}")], b"video/mp4");
		let params: serde_json::Value = serde_json::from_slice(&objects[&format!("params:{reqid}")]).unwrap();
		assert_eq!(params["name"], "clip.mp4");
		// The hash object: SHA-256 of each 128 KiB of ciphertext.
		let ciphertext = &objects["OID1"][..objects["OID1"].len() - 32];
		let digests: Vec<u8> =
			ciphertext.chunks(128 * 1024).flat_map(|c| Sha256::digest(c).to_vec()).collect();
		assert_eq!(digests.len(), 64);
		assert_eq!(objects["OID1__ud-hash"], digests);
	}

	message.from = Some(ME.into());
	let file = client.obs().download_media(&message).await.unwrap().unwrap();
	assert_eq!(file.data, video);
	assert_eq!(file.file_name, "clip.mp4");

	let room = UploadMedia::new("r_room", MediaKind::File, vec![1]);
	assert!(matches!(client.obs().send_media(room).await, Err(linejs::Error::InvalidArgument(_))));
}
