//! E2EE (Letter Sealing) messages, ported from linejs's `base/e2ee`.
//!
//! A message travels as five chunks: `[salt, ciphertext, nonce,
//! senderKeyId, receiverKeyId]`. Version 2 encrypts the JSON payload with
//! AES-256-GCM under `sha256(shared ‖ salt ‖ "Key")`, the shared secret
//! being X25519 between:
//!
//! - in a 1:1 chat, the two accounts' keys;
//! - in a group, the group's shared private key and the sender's public key.
//!
//! The keys live in storage under linejs's names, so a session can move
//! between the two libraries:
//!
//! | key | value |
//! | --- | --- |
//! | `e2eeKeys:<keyId>` | the account's key pairs, from QR login |
//! | `e2eeKeys:<mid>` | the account's current key pair |
//! | `e2eePublicKeys:<mid>:<keyId>` | a contact's public key |
//! | `e2eeGroupKeys:<chatMid>:<keyId>` | a group's shared private key |

use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use curve25519_dalek::montgomery::MontgomeryPoint;
use linejs_thrift::{Protocol, Struct, ThriftStruct, ThriftType, Value};
use linejs_types::{
	ContentType, E2EENegotiationResult, Location, MIDType, Message, Pb1_C13097n4, Pb1_U3,
	getE2EEGroupSharedKey_args, getLastE2EEGroupSharedKey_args, getLastE2EEPublicKeys_args,
	negotiateE2EEPublicKey_args, registerE2EEGroupKey_args,
};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::login_keys::E2EEKeyPair;
use crate::talk::TALK_PATH;
use crate::{Client, Error, Result};

const PROTOCOL: Protocol = Protocol::Compact;

/// E2EE operations. Get one with [`Client::e2ee`].
#[derive(Clone, Copy)]
pub struct E2EE<'a> {
	client: &'a Client,
}

impl Client {
	pub fn e2ee(&self) -> E2EE<'_> {
		E2EE { client: self }
	}
}

/// A group's shared key, one generation of it.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupKey {
	pub key_id: i32,
	pub private_key: [u8; 32],
}

impl std::fmt::Debug for GroupKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("GroupKey").field("key_id", &self.key_id).finish_non_exhaustive()
	}
}

impl E2EE<'_> {
	/// Encrypts a message payload for `to` (a user, group or room mid).
	/// Returns the chunks for [`Message::chunks`].
	///
	/// `content_type` goes into the authenticated data; linejs uses
	/// `NONE` for text and `LOCATION` for a location.
	pub async fn encrypt(&self, to: &str, payload: &Json, content_type: ContentType) -> Result<Vec<Vec<u8>>> {
		let from = self.my_mid()?;
		let me = self.self_key().await?;
		let (spec_version, receiver_key_id, shared) = match chat_kind(to) {
			Some(ChatKind::User) => {
				let peer = self.negotiate(to).await?;
				(peer.spec_version, peer.key_id, x25519(&me.private_key, &peer.public_key))
			}
			Some(ChatKind::Group) => {
				let group = self.group_key(to, None).await?;
				(2, group.key_id, group_secret(&group.private_key, &me.public_key))
			}
			None => return Err(Error::InvalidArgument(format!("cannot send E2EE messages to {to}"))),
		};
		let envelope = Envelope {
			to,
			from: &from,
			sender_key_id: me.key_id,
			receiver_key_id,
			spec_version,
			content_type: content_type.to_i32(),
		};
		let plain = serde_json::to_vec(payload)?;
		Ok(envelope.seal(&shared, &plain, rand::random(), rand::random()))
	}

	/// Encrypts a text message for `to`.
	pub async fn encrypt_text(&self, to: &str, text: &str) -> Result<Vec<Vec<u8>>> {
		self.encrypt(to, &serde_json::json!({ "text": text }), ContentType::NONE).await
	}

	/// Encrypts a location message for `to`.
	pub async fn encrypt_location(&self, to: &str, location: &Location) -> Result<Vec<Vec<u8>>> {
		self.encrypt(to, &serde_json::json!({ "location": location }), ContentType::LOCATION).await
	}

	/// Decrypts an E2EE text or location message in place, as linejs does
	/// for incoming messages: the text goes to `text` and the other payload
	/// fields to `content_metadata`; a location goes to `location`.
	///
	/// Messages without chunks, and other content types (whose chunks
	/// point to encrypted media), are left as they are.
	pub async fn decrypt_message(&self, message: &mut Message) -> Result<()> {
		if message.chunks.as_ref().is_none_or(Vec::is_empty) {
			return Ok(());
		}
		match message.content_type.unwrap_or(ContentType::NONE) {
			ContentType::NONE => {
				let Json::Object(mut fields) = self.decrypt_payload(message).await? else {
					return Err(Error::E2EE("decrypted payload is not a JSON object".into()));
				};
				message.text = Some(match fields.remove("text") {
					Some(Json::String(s)) => s,
					Some(Json::Null) | None => String::new(),
					Some(other) => other.to_string(),
				});
				let metadata = message.content_metadata.get_or_insert_default();
				for (key, value) in fields {
					let value = match value {
						Json::String(s) => s,
						other => other.to_string(),
					};
					metadata.insert(key, value);
				}
			}
			ContentType::LOCATION => {
				let payload = self.decrypt_payload(message).await?;
				if let Some(location) = payload.get("location").filter(|l| !l.is_null()) {
					message.location = Some(serde_json::from_value(location.clone())?);
				}
			}
			_ => {}
		}
		Ok(())
	}

	/// Decrypts the chunks of any E2EE message to its JSON payload.
	pub async fn decrypt_payload(&self, message: &Message) -> Result<Json> {
		let chunks = message.chunks.as_deref().filter(|c| c.len() >= 5);
		let chunks = chunks.ok_or_else(|| Error::E2EE("message has no E2EE chunks".into()))?;
		let from = message.from.as_deref().ok_or_else(|| Error::E2EE("message has no sender".into()))?;
		let to = message.to.as_deref().ok_or_else(|| Error::E2EE("message has no receiver".into()))?;
		let me = self.my_mid()?;
		let is_self = from == me;
		let sender_key_id = key_id(&chunks[3]);
		let receiver_key_id = key_id(&chunks[4]);
		let is_user = match message.to_type {
			Some(t) => t == MIDType::USER,
			None => chat_kind(to) == Some(ChatKind::User),
		};

		let secrets = if is_user {
			let (own_id, peer, peer_id) = if is_self {
				(sender_key_id, to, receiver_key_id)
			} else {
				(receiver_key_id, from, sender_key_id)
			};
			let own = match self.self_key_by_id(own_id)? {
				Some(key) => key,
				None => self.self_key().await?,
			};
			let peer = self.peer_public_key(peer, Some(peer_id)).await?;
			vec![x25519(&own.private_key, &peer)]
		} else {
			let group = self.group_key(to, Some(receiver_key_id)).await?;
			let sender = if is_self {
				match self.self_key_by_id(sender_key_id)? {
					Some(key) => key.public_key,
					None => self.self_key().await?.public_key,
				}
			} else {
				self.peer_public_key(from, Some(sender_key_id)).await?
			};
			group_secrets(&group.private_key, &sender)
		};

		let spec_version =
			message.content_metadata.as_ref().and_then(|m| m.get("e2eeVersion")).map_or("2", String::as_str);
		let plain = if spec_version == "2" {
			let envelope = Envelope {
				to,
				from,
				sender_key_id,
				receiver_key_id,
				spec_version: 2,
				content_type: message.content_type.map_or(0, |c| c.to_i32()),
			};
			let aad = envelope.aad();
			secrets.iter().find_map(|s| open_v2(s, chunks, &aad))
		} else {
			secrets.iter().find_map(|s| open_v1(s, chunks))
		};
		let plain = plain.ok_or_else(|| {
			Error::E2EE(format!("cannot decrypt message {}", message.id.as_deref().unwrap_or("?")))
		})?;
		Ok(serde_json::from_slice(&plain)?)
	}

	/// The account's key pair with this id, from storage.
	pub fn self_key_by_id(&self, key_id: i32) -> Result<Option<E2EEKeyPair>> {
		E2EEKeyPair::load(self.client.storage(), &format!("e2eeKeys:{key_id}"))
	}

	/// The account's current key pair: the one saved for the account, or
	/// else the first key the server has on record that is stored here.
	pub async fn self_key(&self) -> Result<E2EEKeyPair> {
		let mid = self.my_mid()?;
		let pointer = format!("e2eeKeys:{mid}");
		if let Some(key) = E2EEKeyPair::load(self.client.storage(), &pointer)? {
			// A later QR login may have stored a newer copy under the id.
			return Ok(self.self_key_by_id(key.key_id)?.unwrap_or(key));
		}
		let registered: Vec<Pb1_C13097n4> = self.call("getE2EEPublicKeys", Struct::new()).await?;
		for server_key in registered {
			let Some(id) = server_key.key_id else { continue };
			let Some(key) = self.self_key_by_id(id)? else { continue };
			// Skip a key stored for another account under the same id.
			if server_key.key_data.as_deref().is_some_and(|data| data != key.public_key) {
				continue;
			}
			key.store_as(self.client.storage(), &pointer, &Json::from(1))?;
			return Ok(key);
		}
		Err(Error::E2EE("no E2EE key stored for this account; log in with a QR code to receive it".into()))
	}

	/// Creates a key pair for the account, registers its public key and
	/// stores it as the current key, as linejs's `registerE2EEKeyPair`.
	///
	/// QR login stores the keys the phone hands over. Call this only when it
	/// handed over none: it changes the account's current key on the server.
	pub async fn register_key_pair(&self) -> Result<E2EEKeyPair> {
		let mid = self.my_mid()?;
		let private_key = clamp(rand::random());
		let public_key =
			x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key)).to_bytes();
		let request = Pb1_C13097n4 {
			version: Some(1),
			key_id: Some(0),
			key_data: Some(public_key.to_vec()),
			created_time: Some(0),
		};
		let args = Struct::new().with(2, Value::Struct(request.to_struct()));
		let registered: Pb1_C13097n4 = self.call("registerE2EEPublicKey", args).await?;
		let key_id = registered
			.key_id
			.ok_or_else(|| Error::E2EE("registering an E2EE key returned no key id".into()))?;
		let key = E2EEKeyPair { key_id, private_key, public_key };
		let storage = self.client.storage();
		key.store(storage, &Json::from(1))?;
		key.store_as(storage, &format!("e2eeKeys:{mid}"), &Json::from(1))?;
		Ok(key)
	}

	/// A user's public key. With `key_id`, that generation; a cached key is
	/// used, and otherwise the server's current key, which must have that id.
	pub async fn peer_public_key(&self, mid: &str, key_id: Option<i32>) -> Result<[u8; 32]> {
		if let Some(id) = key_id {
			if mid == self.my_mid()? {
				if let Some(key) = self.self_key_by_id(id)? {
					return Ok(key.public_key);
				}
			}
			let cached = self.client.storage().get_string(&format!("e2eePublicKeys:{mid}:{id}"))?;
			if let Some(key) = cached.as_deref().and_then(decode32) {
				return Ok(key);
			}
		}
		let peer = self.negotiate(mid).await?;
		match key_id {
			Some(id) if id != peer.key_id => Err(Error::E2EE(format!(
				"{mid} has no E2EE key {id} any more; its current key is {}",
				peer.key_id
			))),
			_ => Ok(peer.public_key),
		}
	}

	/// The shared key of a group or room. With `key_id`, that generation
	/// (LINE rotates the key when members change); otherwise the current
	/// one. A group with no key yet gets one registered, as the LINE apps
	/// do before their first E2EE message there.
	pub async fn group_key(&self, chat_mid: &str, key_id: Option<i32>) -> Result<GroupKey> {
		if let Some(id) = key_id {
			// The unsuffixed slot is what linejs wrote before keeping
			// every generation.
			for name in [format!("e2eeGroupKeys:{chat_mid}:{id}"), format!("e2eeGroupKeys:{chat_mid}")] {
				if let Some(key) = self.load_group_key(&name)?.filter(|k| k.key_id == id) {
					return Ok(key);
				}
			}
		}
		let mut shared = None;
		if let Some(id) = key_id {
			let args = getE2EEGroupSharedKey_args {
				key_version: Some(2),
				chat_mid: Some(chat_mid.to_string()),
				group_key_id: Some(id),
			};
			match self.call_raw("getE2EEGroupSharedKey", args.to_struct()).await {
				Ok(value) => shared = Some(value),
				// That generation is gone; the current key is the best guess.
				Err(e) if is_not_found(&e) => {}
				Err(e) => return Err(e),
			}
		}
		let shared = match shared {
			Some(value) => value,
			None => {
				let args = getLastE2EEGroupSharedKey_args {
					key_version: Some(2),
					chat_mid: Some(chat_mid.to_string()),
				};
				match self.call_raw("getLastE2EEGroupSharedKey", args.to_struct()).await {
					Ok(value) => value,
					Err(e) if is_not_found(&e) => return self.register_group_key(chat_mid).await,
					Err(e) => return Err(e),
				}
			}
		};
		self.unwrap_group_key(chat_mid, &shared).await
	}

	/// Opens the group key the server holds for this account: AES-256-CBC
	/// under X25519 between this account's key and the key creator's.
	async fn unwrap_group_key(&self, chat_mid: &str, value: &Value) -> Result<GroupKey> {
		let bad = |what: &str| Error::E2EE(format!("group key of {chat_mid}: {what}"));
		let fields = value.as_struct().ok_or_else(|| bad("not a struct"))?;
		let info = Pb1_U3::from_struct(fields);
		// Typed as a string in the schema, but binary.
		let encrypted = fields.get(7).and_then(Value::as_bytes).ok_or_else(|| bad("no encrypted key"))?;
		let (Some(key_id), Some(creator), Some(creator_key_id), Some(receiver_key_id)) =
			(info.group_key_id, info.creator, info.creator_key_id, info.receiver_key_id)
		else {
			return Err(bad("incomplete"));
		};
		let own = self.self_key_by_id(receiver_key_id)?.ok_or_else(|| {
			bad(&format!("it is sealed to this account's key {receiver_key_id}, which is not stored"))
		})?;
		let creator_key = self.peer_public_key(&creator, Some(creator_key_id)).await?;
		let (aes_key, iv) = cbc_key_iv(&x25519(&own.private_key, &creator_key), &[]);
		let plain = cbc::Decryptor::<Aes256>::new(&aes_key.into(), &iv.into())
			.decrypt_padded_vec_mut::<Pkcs7>(encrypted)
			.map_err(|_| bad("cannot decrypt"))?;
		let private_key = plain.try_into().map_err(|_| bad("not 32 bytes"))?;
		let key = GroupKey { key_id, private_key };
		self.store_group_key(chat_mid, &key)?;
		Ok(key)
	}

	/// Creates a group key and seals it to every member's current key.
	async fn register_group_key(&self, chat_mid: &str) -> Result<GroupKey> {
		let me = self.my_mid()?;
		let args = getLastE2EEPublicKeys_args { chat_mid: Some(chat_mid.to_string()) };
		let members: std::collections::BTreeMap<String, Pb1_C13097n4> =
			self.call("getLastE2EEPublicKeys", args.to_struct()).await?;
		let own_id = members
			.get(&me)
			.and_then(|k| k.key_id)
			.ok_or_else(|| Error::E2EE(format!("this account has no E2EE key in {chat_mid}")))?;
		let own = self
			.self_key_by_id(own_id)?
			.ok_or_else(|| Error::E2EE(format!("this account's E2EE key {own_id} is not stored")))?;

		// Clamped, like every key the LINE apps create (linejs #301).
		let private_key = clamp(rand::random());
		let mut args = registerE2EEGroupKey_args {
			key_version: Some(1),
			chat_mid: Some(chat_mid.to_string()),
			members: Some(Vec::new()),
			key_ids: Some(Vec::new()),
			encrypted_shared_keys: Some(Vec::new()),
		};
		for (mid, key) in &members {
			let (Some(id), Some(public)) = (key.key_id, key.key_data.as_deref().and_then(to32)) else {
				continue;
			};
			let (aes_key, iv) = cbc_key_iv(&x25519(&own.private_key, &public), &[]);
			let sealed = cbc::Encryptor::<Aes256>::new(&aes_key.into(), &iv.into())
				.encrypt_padded_vec_mut::<Pkcs7>(&private_key);
			args.members.get_or_insert_default().push(mid.clone());
			args.key_ids.get_or_insert_default().push(id);
			args.encrypted_shared_keys.get_or_insert_default().push(sealed);
		}
		let registered = self.call_raw("registerE2EEGroupKey", args.to_struct()).await?;
		let key_id =
			registered.as_struct().map(Pb1_U3::from_struct).and_then(|r| r.group_key_id).ok_or_else(
				|| Error::E2EE(format!("registering a group key for {chat_mid} returned no id")),
			)?;
		let key = GroupKey { key_id, private_key };
		self.store_group_key(chat_mid, &key)?;
		Ok(key)
	}

	fn load_group_key(&self, name: &str) -> Result<Option<GroupKey>> {
		let json: Json = match self.client.storage().get(name)? {
			Some(Json::String(s)) => serde_json::from_str(&s).unwrap_or(Json::Null),
			Some(other) => other,
			None => return Ok(None),
		};
		let key_id = json["keyId"].as_i64().and_then(|n| i32::try_from(n).ok());
		let private_key = json["privKey"].as_str().and_then(decode32);
		Ok(key_id.zip(private_key).map(|(key_id, private_key)| GroupKey { key_id, private_key }))
	}

	fn store_group_key(&self, chat_mid: &str, key: &GroupKey) -> Result<()> {
		let json = serde_json::json!({ "privKey": STANDARD.encode(key.private_key), "keyId": key.key_id });
		let text = Json::String(serde_json::to_string(&json)?);
		let storage = self.client.storage();
		storage.set(&format!("e2eeGroupKeys:{chat_mid}:{}", key.key_id), text.clone())?;
		// linejs before per-generation slots reads this one.
		storage.set(&format!("e2eeGroupKeys:{chat_mid}"), text)?;
		Ok(())
	}

	async fn negotiate(&self, mid: &str) -> Result<PeerKey> {
		let args = negotiateE2EEPublicKey_args { mid: Some(mid.to_string()) };
		let result: E2EENegotiationResult = self.call("negotiateE2EEPublicKey", args.to_struct()).await?;
		let spec_version = result.spec_version.unwrap_or(2);
		if spec_version == -1 {
			return Err(Error::E2EE(format!("{mid} does not support E2EE")));
		}
		let key = result.public_key.unwrap_or_default();
		let (Some(key_id), Some(public_key)) = (key.key_id, key.key_data.as_deref().and_then(to32)) else {
			return Err(Error::E2EE(format!("{mid} returned no E2EE public key")));
		};
		let cache = format!("e2eePublicKeys:{mid}:{key_id}");
		self.client.storage().set(&cache, STANDARD.encode(public_key).into())?;
		Ok(PeerKey { spec_version, key_id, public_key })
	}

	async fn call_raw(&self, method: &str, args: Struct) -> Result<Value> {
		let timeout = self.client.inner.timeout;
		let value = self.client.request(TALK_PATH, PROTOCOL, method, args, timeout).await?;
		value.ok_or_else(|| Error::EmptyResponse(method.to_string()))
	}

	async fn call<R: ThriftType>(&self, method: &str, args: Struct) -> Result<R> {
		let value = self.call_raw(method, args).await?;
		R::from_value(&value).ok_or_else(|| Error::EmptyResponse(method.to_string()))
	}

	fn my_mid(&self) -> Result<String> {
		self.client.profile().and_then(|p| p.mid).ok_or(Error::NotLoggedIn)
	}
}

struct PeerKey {
	spec_version: i32,
	key_id: i32,
	public_key: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatKind {
	User,
	Group,
}

/// By the mid's first letter, as linejs's `getToType`: `u` is a user, `c`
/// a group and `r` a room.
fn chat_kind(mid: &str) -> Option<ChatKind> {
	match mid.as_bytes().first() {
		Some(b'u') => Some(ChatKind::User),
		Some(b'c' | b'r') => Some(ChatKind::Group),
		_ => None,
	}
}

fn is_not_found(e: &Error) -> bool {
	e.code_name().as_deref() == Some("NOT_FOUND")
}

/// What the authenticated data binds a message to.
struct Envelope<'a> {
	to: &'a str,
	from: &'a str,
	sender_key_id: i32,
	receiver_key_id: i32,
	spec_version: i32,
	content_type: i32,
}

impl Envelope<'_> {
	/// linejs's `generateAAD`: the two mids, then four big-endian i32s.
	fn aad(&self) -> Vec<u8> {
		let mut aad = Vec::with_capacity(self.to.len() + self.from.len() + 16);
		aad.extend_from_slice(self.to.as_bytes());
		aad.extend_from_slice(self.from.as_bytes());
		for n in [self.sender_key_id, self.receiver_key_id, self.spec_version, self.content_type] {
			aad.extend_from_slice(&n.to_be_bytes());
		}
		aad
	}

	/// Version 2 chunks for `plain`.
	fn seal(&self, shared: &[u8; 32], plain: &[u8], salt: [u8; 16], nonce: [u8; 12]) -> Vec<Vec<u8>> {
		let key = sha256(&[shared, &salt, b"Key"]);
		let aad = self.aad();
		let sealed = Aes256Gcm::new(&key.into())
			.encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
			.expect("AES-GCM encryption of an in-memory buffer");
		vec![
			salt.to_vec(),
			sealed,
			nonce.to_vec(),
			self.sender_key_id.to_be_bytes().to_vec(),
			self.receiver_key_id.to_be_bytes().to_vec(),
		]
	}
}

/// Version 2: AES-256-GCM, the tag after the ciphertext.
fn open_v2(shared: &[u8; 32], chunks: &[Vec<u8>], aad: &[u8]) -> Option<Vec<u8>> {
	let (salt, sealed, nonce) = (&chunks[0], &chunks[1], &chunks[2]);
	if nonce.len() != 12 {
		return None;
	}
	let key = sha256(&[shared, salt, b"Key"]);
	Aes256Gcm::new(&key.into()).decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad }).ok()
}

/// Version 1: AES-256-CBC keyed by the salt, no authentication.
fn open_v1(shared: &[u8; 32], chunks: &[Vec<u8>]) -> Option<Vec<u8>> {
	let (key, iv) = cbc_key_iv(shared, &chunks[0]);
	let decryptor = || cbc::Decryptor::<Aes256>::new(&key.into(), &iv.into());
	let plain = decryptor().decrypt_padded_vec_mut::<Pkcs7>(&chunks[1]);
	// linejs retries without the padding check.
	let plain = plain.or_else(|_| decryptor().decrypt_padded_vec_mut::<NoPadding>(&chunks[1])).ok()?;
	// Valid JSON only: a wrong key decrypts to garbage, not an error.
	serde_json::from_slice::<serde::de::IgnoredAny>(&plain).ok()?;
	Some(plain)
}

/// linejs's `byte2int`: a big-endian unsigned integer.
fn key_id(chunk: &[u8]) -> i32 {
	chunk.iter().fold(0u32, |n, b| n.wrapping_mul(256).wrapping_add(u32::from(*b))) as i32
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
	parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().into()
}

/// AES-256-CBC key and IV: `sha256(secret ‖ salt ‖ "Key")`, and the two
/// halves of `sha256(secret ‖ salt ‖ "IV")` XORed.
fn cbc_key_iv(secret: &[u8; 32], salt: &[u8]) -> ([u8; 32], [u8; 16]) {
	let key = sha256(&[secret, salt, b"Key"]);
	let iv = sha256(&[secret, salt, b"IV"]);
	(key, std::array::from_fn(|i| iv[i] ^ iv[16 + i]))
}

/// Standard (clamped) X25519.
pub(crate) fn x25519(private_key: &[u8; 32], public_key: &[u8; 32]) -> [u8; 32] {
	x25519_dalek::x25519(*private_key, *public_key)
}

/// X25519 over all 256 bits of the scalar, without clamping: how the LINE
/// apps compute ECDH. For a clamped key it equals [`x25519`].
pub(crate) fn x25519_unclamped(private_key: &[u8; 32], public_key: &[u8; 32]) -> [u8; 32] {
	let bits = (0..256).rev().map(|i| (private_key[i / 8] >> (i % 8)) & 1 == 1);
	MontgomeryPoint(*public_key).mul_bits_be(bits).to_bytes()
}

fn is_clamped(key: &[u8; 32]) -> bool {
	key[0] & 7 == 0 && key[31] & 192 == 64
}

fn clamp(mut key: [u8; 32]) -> [u8; 32] {
	key[0] &= 248;
	key[31] &= 127;
	key[31] |= 64;
	key
}

/// The shared secret of a group key, as the LINE apps compute it.
fn group_secret(group_key: &[u8; 32], public_key: &[u8; 32]) -> [u8; 32] {
	x25519_unclamped(group_key, public_key)
}

/// Secrets to try for a group message. linejs before #301 made unclamped
/// group keys and used them with clamped X25519, so that comes second.
fn group_secrets(group_key: &[u8; 32], public_key: &[u8; 32]) -> Vec<[u8; 32]> {
	let mut secrets = vec![group_secret(group_key, public_key)];
	if !is_clamped(group_key) {
		secrets.push(x25519(group_key, public_key));
	}
	secrets
}

fn to32(bytes: &[u8]) -> Option<[u8; 32]> {
	bytes.try_into().ok()
}

fn decode32(b64: &str) -> Option<[u8; 32]> {
	STANDARD.decode(b64).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
	use super::*;

	// Made by linejs's formulas with node:crypto and tweetnacl, and
	// x25519Unclamped copied from linejs, independently of this code.
	const ALICE: &str = "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da";
	const ALICE_PUB: &str = "c8feca81be196cdf2cadeabf13c4903d7632dce4955aa68b6e5d9adef54e2616";
	const BOB: &str = "020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4db";
	const BOB_PUB: &str = "73e79971c9110029723632a80b707bf4f62c125763346e1e8718d6c0dcc3aa3a";
	const GROUP: &str = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";
	const SALT: &str = "00112233445566778899aabbccddeeff";
	const NONCE: &str = "0102030405060708090a0b0c";
	const TEXT: &str = "017128b60032d2c299787a2136c5e481e382d8fa53f12013e7b2d48dcd15729998b8cc7d75303eebb9a3986b2c7c55c50051c0bd6ebdf545a74882218572";
	const GROUP_TEXT: &str = "383a1a5e8cd1c26a12eb586ebaa9984ec7406a46a316e81038825281420aca89beea18";
	const V1_TEXT: &str = "1414fbebf10acc12e60ec7a32e51bebf";
	const WRAPPED: &str =
		"e3d4f34d56777bf509cef42d7fe23621e021fe8f1c4936fa104036c965b11a9ae87b9be6ab19d384db74c11fb411f1cb";

	fn hex(s: &str) -> Vec<u8> {
		(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
	}
	fn k(s: &str) -> [u8; 32] {
		hex(s).try_into().unwrap()
	}
	fn chunks(sealed: &str, sid: i32, rid: i32) -> Vec<Vec<u8>> {
		vec![hex(SALT), hex(sealed), hex(NONCE), sid.to_be_bytes().to_vec(), rid.to_be_bytes().to_vec()]
	}
	fn text_envelope() -> Envelope<'static> {
		Envelope {
			to: "u_bob",
			from: "u_alice",
			sender_key_id: 3,
			receiver_key_id: 5,
			spec_version: 2,
			content_type: 0,
		}
	}

	#[test]
	fn x25519_matches_linejs() {
		assert_eq!(
			x25519(&k(GROUP), &k(ALICE_PUB)),
			k("2de95d4cc5331ddc7ba4c7a196a0bcfce21cba5df692ff7041e01526e6888c69")
		);
		assert_eq!(
			x25519_unclamped(&k(GROUP), &k(ALICE_PUB)),
			k("89da8b5df7711dec33e1c1f939d3ba289741a96fd126a91f2410a59fc61a6010")
		);
		// For a clamped key, both agree.
		let clamped = clamp(k(GROUP));
		assert_eq!(x25519_unclamped(&clamped, &k(ALICE_PUB)), x25519(&clamped, &k(ALICE_PUB)));
		assert_eq!(x25519(&k(BOB), &k(ALICE_PUB)), x25519(&k(ALICE), &k(BOB_PUB)));
	}

	#[test]
	fn seals_like_linejs() {
		let shared = x25519(&k(ALICE), &k(BOB_PUB));
		let plain = r#"{"text":"こんにちは E2EE","REPLACE":"{}"}"#;
		let salt = hex(SALT).try_into().unwrap();
		let nonce = hex(NONCE).try_into().unwrap();
		let sealed = text_envelope().seal(&shared, plain.as_bytes(), salt, nonce);
		assert_eq!(sealed, chunks(TEXT, 3, 5));
	}

	#[test]
	fn opens_linejs_messages() {
		// Bob reads Alice's message, and Alice reads her own.
		let aad = text_envelope().aad();
		for shared in [x25519(&k(BOB), &k(ALICE_PUB)), x25519(&k(ALICE), &k(BOB_PUB))] {
			let plain = open_v2(&shared, &chunks(TEXT, 3, 5), &aad).unwrap();
			let json: Json = serde_json::from_slice(&plain).unwrap();
			assert_eq!(json["text"], "こんにちは E2EE");
		}
		// The receiver key id is authenticated.
		let mut other = text_envelope();
		other.receiver_key_id = 6;
		assert_eq!(open_v2(&x25519(&k(BOB), &k(ALICE_PUB)), &chunks(TEXT, 3, 5), &other.aad()), None);

		let v1 = open_v1(&x25519(&k(BOB), &k(ALICE_PUB)), &chunks(V1_TEXT, 3, 5)).unwrap();
		assert_eq!(v1, br#"{"text":"old"}"#);
	}

	#[test]
	fn opens_unclamped_group_messages() {
		let envelope = Envelope { to: "c_group", receiver_key_id: 11, ..text_envelope() };
		let secrets = group_secrets(&k(GROUP), &k(ALICE_PUB));
		assert_eq!(secrets.len(), 2);
		let plain = secrets.iter().find_map(|s| open_v2(s, &chunks(GROUP_TEXT, 3, 11), &envelope.aad()));
		assert_eq!(plain.unwrap(), br#"{"text":"hi group"}"#);
	}

	#[test]
	fn unwraps_group_keys_like_linejs() {
		let (key, iv) = cbc_key_iv(&x25519(&k(BOB), &k(ALICE_PUB)), &[]);
		let plain = cbc::Decryptor::<Aes256>::new(&key.into(), &iv.into())
			.decrypt_padded_vec_mut::<Pkcs7>(&hex(WRAPPED));
		assert_eq!(plain.unwrap(), k(GROUP));
	}

	#[test]
	fn key_ids_and_chat_kinds() {
		assert_eq!(key_id(&[0, 0, 1, 2]), 258);
		assert_eq!(key_id(&[7]), 7);
		assert_eq!(chat_kind("u123"), Some(ChatKind::User));
		assert_eq!(chat_kind("c123"), Some(ChatKind::Group));
		assert_eq!(chat_kind("r123"), Some(ChatKind::Group));
		assert_eq!(chat_kind("s123"), None);
		assert!(is_clamped(&clamp(k(GROUP))));
		assert!(!is_clamped(&k(GROUP)));
	}
}
