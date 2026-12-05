//! TalkService: profile, contacts, chats and messages.

use std::collections::BTreeMap;
use std::time::Duration;

use linejs_thrift::{Protocol, Struct, TType, Value};
use linejs_types::{
	Contact, ContentType, GetAllChatMidsRequest, GetAllChatMidsResponse, GetChatsRequest, GetChatsResponse,
	GetContactsV2Response, Location, MIDType, Message, MessageReactionType, Pb1_E7, Pb1_EnumC13015h6, Pb1_V7,
	Profile, ReactRequest, ReactionType, SyncRequest, SyncResponse, getAllChatMids_args,
	getAllContactIds_args, getChats_args, getProfile_args, getRecentMessagesV2_args, react_args,
	sendChatChecked_args, sendMessage_args, sync_args, unsendMessage_args,
};

use crate::{Client, Error, Result};

pub const TALK_PATH: &str = "/S4";
pub const SYNC_PATH: &str = "/SYNC4";
const PROTOCOL: Protocol = Protocol::Compact;

/// TalkService calls. Get one with [`Client::talk`].
#[derive(Clone, Copy)]
pub struct Talk<'a> {
	client: &'a Client,
}

impl Client {
	pub fn talk(&self) -> Talk<'_> {
		Talk { client: self }
	}
}

/// Revisions to sync from. [`crate::TalkPoller`] keeps these up to date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOptions {
	pub limit: i32,
	pub revision: i64,
	pub global_rev: i64,
	pub individual_rev: i64,
	/// Default: the client's long timeout.
	pub timeout: Option<Duration>,
}

impl Default for SyncOptions {
	fn default() -> Self {
		Self { limit: 100, revision: 0, global_rev: 0, individual_rev: 0, timeout: None }
	}
}

/// A message to send.
#[derive(Debug, Clone)]
pub struct SendMessage {
	pub to: String,
	pub text: Option<String>,
	pub content_type: ContentType,
	pub content_metadata: BTreeMap<String, String>,
	/// Sends the message as a reply to this message id.
	pub related_message_id: Option<String>,
	pub location: Option<Location>,
	/// Letter Sealing. `None` (the default) sends in the clear and, if the
	/// server answers with an `E2EE_*` error, again encrypted, as linejs
	/// does. `Some(true)` always encrypts; `Some(false)` never does.
	pub e2ee: Option<bool>,
}

impl SendMessage {
	pub fn text(to: impl Into<String>, text: impl Into<String>) -> Self {
		Self {
			to: to.into(),
			text: Some(text.into()),
			content_type: ContentType::NONE,
			content_metadata: BTreeMap::new(),
			related_message_id: None,
			location: None,
			e2ee: None,
		}
	}

	pub fn location(to: impl Into<String>, location: Location) -> Self {
		Self {
			text: None,
			content_type: ContentType::LOCATION,
			location: Some(location),
			..Self::text(to, "")
		}
	}

	pub fn reply_to(mut self, message_id: impl Into<String>) -> Self {
		self.related_message_id = Some(message_id.into());
		self
	}

	/// Sets [`Self::e2ee`].
	pub fn e2ee(mut self, e2ee: bool) -> Self {
		self.e2ee = Some(e2ee);
		self
	}
}

/// Where a reply to `message` goes: the sender for a 1:1 chat, otherwise
/// the group or room.
pub fn reply_target(message: &Message) -> Option<&str> {
	match message.to_type {
		Some(MIDType::USER) | None => message.from.as_deref(),
		Some(_) => message.to.as_deref(),
	}
}

impl Talk<'_> {
	pub async fn get_profile(&self) -> Result<Profile> {
		self.client.call(TALK_PATH, PROTOCOL, "getProfile", &getProfile_args::default()).await
	}

	/// Fetches operations (events) after the given revisions.
	pub async fn sync(&self, options: &SyncOptions) -> Result<SyncResponse> {
		let args = sync_args {
			request: Some(SyncRequest {
				last_revision: Some(options.revision),
				count: Some(options.limit),
				last_global_revision: Some(options.global_rev),
				last_individual_revision: Some(options.individual_rev),
				..Default::default()
			}),
		};
		let timeout = options.timeout.unwrap_or_else(|| self.client.long_timeout());
		self.client.call_with_timeout(SYNC_PATH, PROTOCOL, "sync", &args, timeout).await
	}

	/// Sends a message, encrypted or not as [`SendMessage::e2ee`] says.
	///
	/// Encrypting needs the account's E2EE key, which QR login stores.
	pub async fn send_message(&self, msg: SendMessage) -> Result<Message> {
		match msg.e2ee {
			Some(true) => self.send_encrypted(msg).await,
			Some(false) => self.send_raw(msg, None).await,
			None => match self.send_raw(msg.clone(), None).await {
				Err(e) if e.code_name().is_some_and(|c| c.contains("E2EE")) => self.send_encrypted(msg).await,
				result => result,
			},
		}
	}

	async fn send_encrypted(&self, mut msg: SendMessage) -> Result<Message> {
		let e2ee = self.client.e2ee();
		let chunks = match (msg.location.take(), msg.text.take()) {
			(Some(location), _) => {
				msg.content_type = ContentType::LOCATION;
				e2ee.encrypt_location(&msg.to, &location).await?
			}
			(None, Some(text)) => e2ee.encrypt_text(&msg.to, &text).await?,
			(None, None) => {
				return Err(Error::InvalidArgument("an E2EE message needs text or a location".into()));
			}
		};
		// What linejs sends alongside the chunks.
		let metadata = &mut msg.content_metadata;
		metadata.insert("e2eeVersion".into(), "2".into());
		metadata.insert("contentType".into(), msg.content_type.to_i32().to_string());
		metadata.insert("e2eeMark".into(), "2".into());
		self.send_raw(msg, Some(chunks)).await
	}

	pub(crate) async fn send_raw(&self, msg: SendMessage, chunks: Option<Vec<Vec<u8>>>) -> Result<Message> {
		let reply = msg.related_message_id.is_some();
		let message = Message {
			to: Some(msg.to),
			created_time: Some(0),
			delivered_time: Some(0),
			has_content: Some(false),
			content_type: Some(msg.content_type),
			content_metadata: Some(msg.content_metadata),
			session_id: Some(0),
			text: msg.text,
			location: msg.location,
			chunks,
			related_message_id: msg.related_message_id,
			message_relation_type: reply.then_some(Pb1_EnumC13015h6::REPLY),
			related_message_service_code: reply.then_some(Pb1_E7::TALK),
			..Default::default()
		};
		let args =
			sendMessage_args { seq: Some(self.client.next_reqseq("talk").await?), message: Some(message) };
		self.client.call(TALK_PATH, PROTOCOL, "sendMessage", &args).await
	}

	pub async fn send_text(&self, to: &str, text: &str) -> Result<Message> {
		self.send_message(SendMessage::text(to, text)).await
	}

	/// Replies to `message` in the chat it came from, quoting it. A reply to
	/// an E2EE message is encrypted too.
	pub async fn reply_text(&self, message: &Message, text: &str) -> Result<Message> {
		let to = reply_target(message)
			.ok_or_else(|| Error::InvalidArgument("message has no sender or chat".into()))?;
		let mut msg = SendMessage::text(to, text);
		msg.related_message_id = message.id.clone();
		if message.chunks.as_ref().is_some_and(|c| !c.is_empty()) {
			msg.e2ee = Some(true);
		}
		self.send_message(msg).await
	}

	pub async fn unsend_message(&self, message_id: &str) -> Result<()> {
		let args = unsendMessage_args {
			seq: Some(self.client.next_reqseq("talk").await?),
			message_id: Some(message_id.to_string()),
		};
		self.client.call_void(TALK_PATH, PROTOCOL, "unsendMessage", &args).await
	}

	/// Reacts to a message; [`MessageReactionType::UNDO`] takes the
	/// reaction back.
	pub async fn react(&self, message_id: &str, reaction: MessageReactionType) -> Result<()> {
		let id = message_id
			.parse()
			.map_err(|_| Error::InvalidArgument(format!("not a message id: {message_id}")))?;
		let args = react_args {
			react_request: Some(ReactRequest {
				req_seq: Some(self.client.next_reqseq("talk").await?),
				message_id: Some(id),
				reaction_type: Some(ReactionType { predefined_reaction_type: Some(reaction) }),
			}),
		};
		self.client.call_void(TALK_PATH, PROTOCOL, "react", &args).await
	}

	/// The newest `count` messages of a chat (user, group or room), oldest
	/// first. E2EE messages come encrypted: decrypt them with
	/// [`E2EE::decrypt_message`](crate::E2EE::decrypt_message).
	pub async fn get_recent_messages(&self, chat_mid: &str, count: i32) -> Result<Vec<Message>> {
		let args = getRecentMessagesV2_args {
			message_box_id: Some(chat_mid.to_string()),
			messages_count: Some(count),
		};
		let mut messages: Vec<Message> =
			self.client.call(TALK_PATH, PROTOCOL, "getRecentMessagesV2", &args).await?;
		messages.sort_by_key(|m| m.created_time.unwrap_or_default());
		Ok(messages)
	}

	/// Marks a chat as read up to `last_message_id`.
	pub async fn send_chat_checked(&self, chat_mid: &str, last_message_id: &str) -> Result<()> {
		let args = sendChatChecked_args {
			seq: Some(self.client.next_reqseq("talk").await?),
			chat_mid: Some(chat_mid.to_string()),
			last_message_id: Some(last_message_id.to_string()),
			session_id: None,
		};
		self.client.call_void(TALK_PATH, PROTOCOL, "sendChatChecked", &args).await
	}

	pub async fn get_contact(&self, mid: &str) -> Result<Contact> {
		// getContact_args is not in the schema; field 2 is the mid.
		let args = Struct::new().with(2, Value::string(mid));
		self.raw_call(TALK_PATH, "getContact", args).await
	}

	pub async fn get_contacts_v2(&self, mids: &[&str]) -> Result<GetContactsV2Response> {
		// getContactsV2_args is not in the schema: request { 1: list<string> }.
		let list =
			Value::List { elem: TType::String, items: mids.iter().map(|m| Value::string(*m)).collect() };
		let args = Struct::new().with(1, Value::Struct(Struct::new().with(1, list)));
		self.raw_call(TALK_PATH, "getContactsV2", args).await
	}

	pub async fn get_all_contact_ids(&self) -> Result<Vec<String>> {
		self.client.call(TALK_PATH, PROTOCOL, "getAllContactIds", &getAllContactIds_args::default()).await
	}

	pub async fn get_chats(
		&self,
		chat_mids: &[&str],
		with_members: bool,
		with_invitees: bool,
	) -> Result<GetChatsResponse> {
		let args = getChats_args {
			request: Some(GetChatsRequest {
				chat_mids: Some(chat_mids.iter().map(|m| m.to_string()).collect()),
				with_members: Some(with_members),
				with_invitees: Some(with_invitees),
			}),
			sync_reason: Some(Pb1_V7::INTERNAL),
		};
		self.client.call(TALK_PATH, PROTOCOL, "getChats", &args).await
	}

	pub async fn get_all_chat_mids(
		&self,
		with_member_chats: bool,
		with_invited_chats: bool,
	) -> Result<GetAllChatMidsResponse> {
		let args = getAllChatMids_args {
			request: Some(GetAllChatMidsRequest {
				with_member_chats: Some(with_member_chats),
				with_invited_chats: Some(with_invited_chats),
			}),
			sync_reason: Some(Pb1_V7::INTERNAL),
		};
		self.client.call(TALK_PATH, PROTOCOL, "getAllChatMids", &args).await
	}

	async fn raw_call<R: linejs_thrift::ThriftType>(
		&self,
		path: &str,
		method: &str,
		args: Struct,
	) -> Result<R> {
		let value = self
			.client
			.request(path, PROTOCOL, method, args, self.client.inner.timeout)
			.await?
			.ok_or_else(|| Error::EmptyResponse(method.to_string()))?;
		R::from_value(&value).ok_or_else(|| Error::EmptyResponse(method.to_string()))
	}
}
