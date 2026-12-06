//! The LINE data behind the web and desktop clients, as WingsuitEagle's
//! `ChatService`:
//! the chat list, display names, per-chat message logs with short `ref`
//! numbers, sending, read receipts, and the live message stream.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use linerust::types::{ContentType, Message, MessageReactionType, OpType, Pb1_EnumC13015h6};
use linerust::{Client, MediaKind, SendMessage, UploadMedia};
use serde::Serialize;
use serde_json::{Value, json};

/// Characters of a replied-to message quoted in a reply.
const QUOTE_LIMIT: usize = 140;
/// Messages kept per chat.
const LOG_LIMIT: usize = 500;
/// Messages that keep a `ref`.
const REF_LIMIT: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
	User,
	Group,
}

/// A chat as the frontend sees it.
#[derive(Debug, Clone, Serialize)]
pub struct Conversation {
	pub mid: String,
	pub name: String,
	pub kind: Kind,
	pub unread: u32,
	/// Epoch milliseconds of the last message seen (0 = none).
	#[serde(rename = "lastActivity")]
	pub last_activity: i64,
	#[serde(rename = "lastText", skip_serializing_if = "Option::is_none")]
	pub last_text: Option<String>,
	/// The chat's picture: a `picturePath` on LINE's CDN (see
	/// [`linerust::picture_url`]).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub picture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sticker {
	pub id: String,
	pub animated: bool,
}

/// One message as the web client shows it.
#[derive(Debug, Clone)]
pub struct Entry {
	pub reference: u64,
	pub chat_mid: String,
	pub id: Option<String>,
	/// Epoch milliseconds.
	pub at: i64,
	pub sender_mid: String,
	pub sender: String,
	/// Display-ready text, or a `[Sticker]`-style label.
	pub body: String,
	pub content_type: String,
	pub mine: bool,
	pub edited: bool,
	pub sticker: Option<Sticker>,
	pub reply_to_id: Option<String>,
	/// The message as LINE sent it, decrypted.
	pub message: Message,
}

impl Entry {
	pub fn has_media(&self) -> bool {
		matches!(self.content_type.as_str(), "IMAGE" | "VIDEO" | "AUDIO" | "FILE")
	}
}

/// A failure to show the user, with the HTTP status that fits it.
#[derive(Debug, Clone)]
pub struct ServiceError {
	pub status: u16,
	pub message: String,
}

impl ServiceError {
	pub fn new(status: u16, message: impl Into<String>) -> Self {
		Self { status, message: message.into() }
	}
}

impl From<linerust::Error> for ServiceError {
	fn from(e: linerust::Error) -> Self {
		Self::new(502, e.to_string())
	}
}

impl std::fmt::Display for ServiceError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(&self.message)
	}
}

pub type ServiceResult<T> = Result<T, ServiceError>;

/// A message as it arrived from LINE.
#[derive(Debug, Clone)]
pub struct Incoming {
	pub entry: Entry,
	pub conversation: Conversation,
}

/// What the live stream reports.
#[derive(Debug, Clone)]
pub enum Event {
	Message(Box<Incoming>),
	/// Someone read messages in this chat: the read counts of our own
	/// messages there may have changed.
	Read {
		chat_mid: String,
	},
}

#[derive(Default)]
struct State {
	book: HashMap<String, Conversation>,
	names: HashMap<String, String>,
	entries: BTreeMap<u64, Entry>,
	by_id: HashMap<String, u64>,
	logs: HashMap<String, Vec<u64>>,
	/// Per chat: each other member's newest read message id.
	reads: HashMap<String, HashMap<String, i64>>,
	/// Profile and group pictures by mid.
	pictures: HashMap<String, String>,
	next_ref: u64,
}

impl State {
	fn upsert(&mut self, mid: &str, name: Option<String>, kind: Option<Kind>) -> &mut Conversation {
		let conversation = self.book.entry(mid.to_string()).or_insert_with(|| Conversation {
			mid: mid.to_string(),
			name: mid.to_string(),
			kind: kind_of(mid),
			unread: 0,
			last_activity: 0,
			last_text: None,
			picture: None,
		});
		if conversation.picture.is_none() {
			conversation.picture = self.pictures.get(mid).cloned();
		}
		if let Some(name) = name.filter(|n| !n.is_empty()) {
			conversation.name = name;
		}
		if let Some(kind) = kind {
			conversation.kind = kind;
		}
		conversation
	}

	/// Remembers a user's or chat's picture.
	fn set_picture(&mut self, mid: &str, path: Option<String>) {
		let Some(path) = path.filter(|p| !p.is_empty()) else { return };
		if let Some(conversation) = self.book.get_mut(mid) {
			conversation.picture = Some(path.clone());
		}
		self.pictures.insert(mid.to_string(), path);
	}

	fn touch(&mut self, mid: &str, at: i64, text: &str, unread: bool) {
		let conversation = self.upsert(mid, None, None);
		if at >= conversation.last_activity {
			conversation.last_activity = at;
			conversation.last_text = Some(text.to_string());
		}
		if unread {
			conversation.unread += 1;
		}
	}

	fn create(&mut self, mut entry: Entry) -> u64 {
		self.next_ref += 1;
		let reference = self.next_ref;
		entry.reference = reference;
		if let Some(id) = &entry.id {
			self.by_id.insert(id.clone(), reference);
		}
		self.entries.insert(reference, entry);
		while self.entries.len() > REF_LIMIT {
			let (old, evicted) = self.entries.pop_first().expect("not empty");
			if let Some(id) = evicted.id
				&& self.by_id.get(&id) == Some(&old)
			{
				self.by_id.remove(&id);
			}
		}
		reference
	}

	fn append(&mut self, reference: u64) {
		let Some(entry) = self.entries.get(&reference) else { return };
		let chat = entry.chat_mid.clone();
		let log = self.logs.entry(chat).or_default();
		log.push(reference);
		let entries = &self.entries;
		log.retain(|r| entries.contains_key(r));
		log.sort_by_key(|r| (entries[r].at, *r));
		if log.len() > LOG_LIMIT {
			log.drain(..log.len() - LOG_LIMIT);
		}
	}

	fn messages(&self, chat: &str) -> Vec<Entry> {
		let refs = self.logs.get(chat).map(Vec::as_slice).unwrap_or_default();
		refs.iter().filter_map(|r| self.entries.get(r).cloned()).collect()
	}
}

/// A chat as the frontends see it.
pub fn conversation_dto(conversation: &Conversation) -> Value {
	serde_json::to_value(conversation).expect("conversations serialize")
}

/// `u...` is a user (1:1 chat); `c...` and `r...` are groups and rooms.
pub fn kind_of(mid: &str) -> Kind {
	if mid.starts_with('u') { Kind::User } else { Kind::Group }
}

fn short_mid(mid: &str) -> String {
	if mid.chars().count() > 12 {
		format!("{}…", mid.chars().take(9).collect::<String>())
	} else {
		mid.to_string()
	}
}

/// Text received from LINE made safe to show: no escape sequences or
/// control characters, tabs as spaces, newlines kept.
pub fn sanitize(text: &str) -> String {
	let mut out = String::with_capacity(text.len());
	let mut chars = text.chars().peekable();
	while let Some(c) = chars.next() {
		match c {
			'\u{1b}' => skip_escape(&mut chars),
			'\r' => {
				chars.next_if_eq(&'\n');
				out.push('\n');
			}
			'\t' => out.push_str("  "),
			'\n' => out.push('\n'),
			c if c.is_control() => {}
			c => out.push(c),
		}
	}
	out
}

/// Skips the rest of an ANSI CSI (`ESC [ ...`) or OSC (`ESC ] ... BEL`)
/// sequence after its ESC.
fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
	match chars.peek() {
		Some('[') => {
			chars.next();
			for c in chars.by_ref() {
				if ('@'..='~').contains(&c) {
					break;
				}
			}
		}
		Some(']') => {
			chars.next();
			while let Some(c) = chars.next() {
				if c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
					break;
				}
			}
		}
		_ => {}
	}
}

/// Readable body: the text, or a label such as `[Sticker]` for other
/// content.
pub fn describe(
	content_type: &str,
	text: Option<&str>,
	metadata: Option<&BTreeMap<String, String>>,
) -> String {
	if content_type == "NONE" || content_type.is_empty() {
		return text.unwrap_or_default().to_string();
	}
	let label = match content_type {
		"IMAGE" => "Image",
		"VIDEO" => "Video",
		"AUDIO" => "Audio",
		"STICKER" => "Sticker",
		"FILE" => "File",
		"LOCATION" => "Location",
		"CONTACT" => "Contact",
		"CALL" => "Call",
		"GIFT" => "Gift",
		"POSTNOTIFICATION" => "Post",
		"RICH" => "Rich message",
		"FLEX" => "Flex message",
		"LINK" => "Link",
		"APPLINK" => "App link",
		"MUSIC" => "Music",
		"PAYMENT" => "Payment",
		"CHATEVENT" => "Chat event",
		"GROUPBOARD" => "Group board",
		"HTML" => "HTML",
		"PDF" => "PDF",
		other => return labelled(&other.to_lowercase(), text),
	};
	let meta = |key: &str| metadata.and_then(|m| m.get(key)).filter(|v| !v.is_empty());
	match (content_type, meta("FILE_NAME"), meta("STKTXT")) {
		("FILE", Some(name), _) => format!("[{label}: {name}]"),
		("STICKER", _, Some(text)) => format!("[{label}: {text}]"),
		_ => labelled(label, text),
	}
}

fn labelled(label: &str, text: Option<&str>) -> String {
	match text.filter(|t| !t.is_empty()) {
		Some(text) => format!("[{label}] {text}"),
		None => format!("[{label}]"),
	}
}

/// The sticker of a sticker message, from its metadata.
pub fn sticker_of(content_type: &str, metadata: Option<&BTreeMap<String, String>>) -> Option<Sticker> {
	if content_type != "STICKER" {
		return None;
	}
	let metadata = metadata?;
	let id = metadata
		.get("STKID")
		.filter(|id| (1..=15).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()))?;
	// STKOPT lists flags: "A" animated, "S" sound, "P" popup.
	let animated = metadata.get("STKOPT").is_some_and(|o| o.split_whitespace().any(|f| f == "A"));
	Some(Sticker { id: id.clone(), animated })
}

/// The kind of media message for an uploaded file's media type.
pub fn media_kind(mime: &str) -> MediaKind {
	match mime {
		"image/gif" => MediaKind::Gif,
		m if m.starts_with("image/") => MediaKind::Image,
		m if m.starts_with("video/") => MediaKind::Video,
		m if m.starts_with("audio/") => MediaKind::Audio,
		_ => MediaKind::File,
	}
}

pub fn media_kind_name(kind: MediaKind) -> &'static str {
	match kind {
		MediaKind::Image => "image",
		MediaKind::Gif => "gif",
		MediaKind::Video => "video",
		MediaKind::Audio => "audio",
		MediaKind::File => "file",
	}
}

pub const REACTIONS: [&str; 6] = ["NICE", "LOVE", "FUN", "AMAZING", "SAD", "OMG"];

pub fn reaction(name: &str) -> Option<MessageReactionType> {
	Some(match name {
		"NICE" => MessageReactionType::NICE,
		"LOVE" => MessageReactionType::LOVE,
		"FUN" => MessageReactionType::FUN,
		"AMAZING" => MessageReactionType::AMAZING,
		"SAD" => MessageReactionType::SAD,
		"OMG" => MessageReactionType::OMG,
		_ => return None,
	})
}

pub struct ChatService {
	client: Client,
	me_mid: String,
	me_name: String,
	me_picture: Option<String>,
	state: Mutex<State>,
}

impl ChatService {
	/// For a client that is logged in.
	pub fn new(client: Client) -> Self {
		let profile = client.profile().unwrap_or_default();
		Self {
			client,
			me_mid: profile.mid.unwrap_or_default(),
			me_name: profile.display_name.unwrap_or_default(),
			me_picture: profile.picture_path.filter(|p| !p.is_empty()),
			state: Mutex::new(State::default()),
		}
	}

	pub fn me(&self) -> (&str, &str) {
		(&self.me_mid, &self.me_name)
	}

	/// The account's own profile picture path.
	pub fn me_picture(&self) -> Option<&str> {
		self.me_picture.as_deref()
	}

	fn state(&self) -> std::sync::MutexGuard<'_, State> {
		self.state.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// Loads friends, groups and rooms. Returns warnings for what failed.
	pub async fn load(&self) -> Vec<String> {
		let (friends, chats) = tokio::join!(self.client.fetch_friends(), self.client.fetch_joined_chats());
		let mut warnings = Vec::new();
		let mut state = self.state();
		match friends {
			Ok(friends) => {
				for friend in friends {
					let name = Some(sanitize(&friend.display_name)).filter(|n| !n.is_empty());
					let name = name.unwrap_or_else(|| short_mid(&friend.mid));
					state.names.insert(friend.mid.clone(), name.clone());
					state.upsert(&friend.mid, Some(name), Some(Kind::User));
					state.set_picture(&friend.mid, friend.picture_path);
				}
			}
			Err(e) => warnings.push(format!("Could not load friends: {e}")),
		}
		match chats {
			Ok(chats) => {
				for chat in chats {
					let Some(mid) = chat.chat_mid else { continue };
					let name = chat.chat_name.map(|n| sanitize(&n)).filter(|n| !n.is_empty());
					state.upsert(&mid, Some(name.unwrap_or_else(|| mid.clone())), Some(Kind::Group));
					state.set_picture(&mid, chat.picture_path);
				}
			}
			Err(e) => warnings.push(format!("Could not load groups: {e}")),
		}
		warnings
	}

	/// Every known chat, most recent first.
	pub fn conversations(&self) -> Vec<Conversation> {
		let mut list: Vec<Conversation> = self.state().book.values().cloned().collect();
		list.sort_by(|a, b| {
			b.last_activity
				.cmp(&a.last_activity)
				.then(b.unread.cmp(&a.unread))
				.then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
				.then_with(|| a.mid.cmp(&b.mid))
		});
		list
	}

	pub fn conversation(&self, mid: &str) -> Option<Conversation> {
		self.state().book.get(mid).cloned()
	}

	pub fn entry(&self, reference: u64) -> Option<Entry> {
		self.state().entries.get(&reference).cloned()
	}

	/// A message as the frontends see it: display data only, no LINE
	/// handles. A reply carries the quoted message while it is still known.
	pub fn message_dto(&self, entry: &Entry) -> Value {
		let read_count = self.read_count(entry);
		let mut dto = json!({
			"ref": entry.reference,
			"chatMid": entry.chat_mid,
			"at": entry.at,
			"senderMid": entry.sender_mid,
			"sender": entry.sender,
			"body": entry.body,
			"contentType": entry.content_type,
			"mine": entry.mine,
			"edited": entry.edited,
			"media": entry.has_media(),
		});
		if !entry.mine
			&& let Some(picture) = self.state().pictures.get(&entry.sender_mid)
		{
			dto["senderPicture"] = json!(picture);
		}
		if let Some(count) = read_count {
			dto["readCount"] = json!(count);
		}
		if let Some(id) = &entry.id {
			dto["id"] = json!(id);
		}
		if let Some(sticker) = &entry.sticker {
			dto["sticker"] = json!({ "id": sticker.id, "animated": sticker.animated });
		}
		if let Some(id) = &entry.reply_to_id {
			let mut reply = json!({ "id": id });
			if let Some(original) = self.entry_by_id(id) {
				let body = if original.body.chars().count() > QUOTE_LIMIT {
					format!("{}…", original.body.chars().take(QUOTE_LIMIT).collect::<String>())
				} else {
					original.body
				};
				reply["ref"] = json!(original.reference);
				reply["senderMid"] = json!(original.sender_mid);
				reply["sender"] = json!(original.sender);
				reply["body"] = json!(body);
			}
			dto["replyTo"] = reply;
		}
		dto
	}

	pub fn entry_by_id(&self, id: &str) -> Option<Entry> {
		let state = self.state();
		state.by_id.get(id).and_then(|r| state.entries.get(r)).cloned()
	}

	/// Messages seen in a chat, oldest first.
	pub fn messages(&self, chat: &str) -> Vec<Entry> {
		self.state().messages(chat)
	}

	pub async fn name_of(&self, mid: &str) -> String {
		if mid == self.me_mid {
			return "You".into();
		}
		if let Some(name) = self.state().names.get(mid) {
			return name.clone();
		}
		if !mid.starts_with('u') {
			return short_mid(mid);
		}
		let name = match self.client.talk().get_contact(mid).await {
			Ok(contact) => {
				self.state()
					.set_picture(mid, contact.picture_path.clone().or(contact.picture_status.clone()));
				let name = contact.display_name_overridden.filter(|n| !n.is_empty()).or(contact.display_name);
				Some(sanitize(&name.unwrap_or_default()))
					.filter(|n| !n.is_empty())
					.unwrap_or_else(|| short_mid(mid))
			}
			Err(_) => short_mid(mid),
		};
		self.state().names.insert(mid.to_string(), name.clone());
		name
	}

	/// The chat for a mid, named, added to the list if new.
	pub async fn conversation_for(&self, mid: &str) -> Conversation {
		if let Some(known) = self.conversation(mid).filter(|c| c.name != c.mid) {
			return known;
		}
		let name = match kind_of(mid) {
			Kind::User => Some(self.name_of(mid).await),
			Kind::Group => match self.client.talk().get_chats(&[mid], false, false).await {
				Ok(res) => res.chats.unwrap_or_default().into_iter().next().and_then(|c| {
					self.state().set_picture(mid, c.picture_path);
					c.chat_name
				}),
				Err(_) => None,
			}
			.map(|n| sanitize(&n))
			.filter(|n| !n.is_empty()),
		};
		self.state().upsert(mid, name, None).clone()
	}

	/// The chat a talk message belongs to: the other user of a 1:1 chat, or
	/// the group or room.
	fn chat_of(&self, message: &Message) -> String {
		let to = message.to.clone().unwrap_or_default();
		let from = message.from.clone().unwrap_or_default();
		if to.starts_with('u') && from != self.me_mid { from } else { to }
	}

	async fn entry_for(&self, mut message: Message, chat_mid: &str, body: Option<String>) -> Entry {
		let decrypted = self.client.e2ee().decrypt_message(&mut message).await;
		let content_type = message.content_type.unwrap_or(ContentType::NONE).to_string();
		let from = message.from.clone().unwrap_or_default();
		let mine = from == self.me_mid;
		let metadata = message.content_metadata.as_ref();
		let body = body.unwrap_or_else(|| match (&decrypted, content_type.as_str()) {
			(Err(_), "NONE") => "[Encrypted message]".into(),
			_ => sanitize(&describe(&content_type, message.text.as_deref(), metadata)),
		});
		let sticker = sticker_of(&content_type, metadata);
		let reply_to_id = message
			.related_message_id
			.clone()
			.filter(|id| !id.is_empty() && message.message_relation_type == Some(Pb1_EnumC13015h6::REPLY));
		let at = message.created_time.filter(|t| *t > 0).unwrap_or_else(now_ms);
		Entry {
			reference: 0,
			chat_mid: chat_mid.to_string(),
			id: message.id.clone().filter(|id| !id.is_empty()),
			at,
			sender: if mine { "You".into() } else { self.name_of(&from).await },
			sender_mid: from,
			body,
			content_type,
			mine,
			edited: false,
			sticker,
			reply_to_id,
			message,
		}
	}

	/// Fetches the newest `limit` messages of a chat and makes them its log.
	/// Messages that arrived live and are newer are kept.
	pub async fn history(&self, chat_mid: &str, limit: usize) -> ServiceResult<()> {
		let messages = self.client.talk().get_recent_messages(chat_mid, limit as i32).await?;
		let mut fetched = Vec::with_capacity(messages.len());
		for message in messages {
			fetched.push(self.entry_for(message, chat_mid, None).await);
		}
		fetched.sort_by_key(|e| e.at);
		let skip = fetched.len().saturating_sub(limit);
		let mut state = self.state();
		let mut refs = Vec::new();
		for entry in fetched.into_iter().skip(skip) {
			let existing = entry.id.as_ref().and_then(|id| state.by_id.get(id)).copied();
			refs.push(existing.unwrap_or_else(|| state.create(entry)));
		}
		let newest = refs.last().and_then(|r| state.entries.get(r)).map(|e| (e.at, e.body.clone()));
		let fetched_ids: std::collections::HashSet<String> =
			refs.iter().filter_map(|r| state.entries.get(r)?.id.clone()).collect();
		let newest_at = newest.as_ref().map_or(0, |(at, _)| *at);
		let live: Vec<u64> = state
			.messages(chat_mid)
			.into_iter()
			.filter(|e| !e.id.as_ref().is_some_and(|id| fetched_ids.contains(id)) && e.at >= newest_at)
			.map(|e| e.reference)
			.collect();
		refs.extend(live);
		state.logs.insert(chat_mid.to_string(), refs);
		if let Some((at, text)) = newest {
			state.touch(chat_mid, at, &text, false);
		}
		Ok(())
	}

	/// Sends a text message, optionally as a reply. Plain unless the chat
	/// requires E2EE, then encrypted.
	pub async fn send_text(
		&self,
		chat_mid: &str,
		text: &str,
		reply_to: Option<&str>,
	) -> ServiceResult<Entry> {
		self.conversation_for(chat_mid).await;
		let mut msg = SendMessage::text(chat_mid, text);
		if let Some(id) = reply_to {
			msg = msg.reply_to(id);
		}
		let sent = self.client.talk().send_message(msg).await?;
		let mut entry = self.entry_for(sent, chat_mid, Some(sanitize(text))).await;
		if let Some(existing) = entry.id.as_deref().and_then(|id| self.entry_by_id(id)) {
			return Ok(existing);
		}
		entry.mine = true;
		entry.sender = "You".into();
		// The echo may not repeat the relation, but this is a reply either way.
		if let Some(id) = reply_to {
			entry.reply_to_id = Some(id.to_string());
		}
		let mut state = self.state();
		let reference = state.create(entry);
		state.append(reference);
		let entry = state.entries[&reference].clone();
		state.touch(chat_mid, entry.at, &entry.body, false);
		Ok(entry)
	}

	/// Sends a file as an E2EE image, GIF, video, audio or file message.
	/// Returns the kind it was sent as.
	pub async fn send_file(
		&self,
		chat_mid: &str,
		data: Vec<u8>,
		mime: &str,
		file_name: &str,
	) -> ServiceResult<MediaKind> {
		if chat_mid.starts_with('r') {
			return Err(ServiceError::new(400, "Media can only be sent to friends and groups, not rooms."));
		}
		self.conversation_for(chat_mid).await;
		let kind = media_kind(mime);
		let upload = UploadMedia::new(chat_mid, kind, data).file_name(file_name).mime_type(mime);
		self.client.obs().send_media(upload).await?;
		Ok(kind)
	}

	pub async fn react(&self, entry: &Entry, reaction: MessageReactionType) -> ServiceResult<()> {
		let id = entry
			.id
			.as_deref()
			.ok_or_else(|| ServiceError::new(400, "This message cannot be reacted to."))?;
		Ok(self.client.talk().react(id, reaction).await?)
	}

	pub async fn unsend(&self, entry: &Entry) -> ServiceResult<()> {
		let id =
			entry.id.as_deref().ok_or_else(|| ServiceError::new(400, "This message cannot be unsent."))?;
		self.client.talk().unsend_message(id).await?;
		let mut state = self.state();
		if let Some(log) = state.logs.get_mut(&entry.chat_mid) {
			log.retain(|r| *r != entry.reference);
		}
		Ok(())
	}

	/// Marks a chat read up to its newest message from someone else.
	pub async fn mark_read(&self, chat_mid: &str) -> ServiceResult<()> {
		let last = {
			let mut state = self.state();
			if let Some(c) = state.book.get_mut(chat_mid) {
				c.unread = 0;
			}
			// A read receipt for one of our own messages is ILLEGAL_ARGUMENT.
			state.messages(chat_mid).into_iter().rev().find(|e| !e.mine && e.id.is_some())
		};
		if let Some(id) = last.and_then(|e| e.id) {
			self.client.talk().send_chat_checked(chat_mid, &id).await?;
		}
		Ok(())
	}

	/// A media message's content, with its media type.
	pub async fn media(&self, entry: &Entry) -> ServiceResult<(Vec<u8>, String)> {
		if !entry.has_media() {
			return Err(ServiceError::new(404, "This message has no media."));
		}
		let file = self.client.obs().fetch_media(&entry.message).await?;
		let reported = file
			.content_type
			.as_deref()
			.map(|t| t.split(';').next().unwrap_or_default().trim().to_lowercase());
		let reported = reported.filter(|t| !t.is_empty() && t != "application/octet-stream");
		let mime =
			reported.unwrap_or_else(|| sniff(&file.data, &file.file_name, &entry.content_type).to_string());
		Ok((file.data, mime))
	}

	/// Handles one message from the sync stream. `None` for one already
	/// known.
	pub async fn receive(&self, message: Message) -> Option<Incoming> {
		if let Some(id) = message.id.as_deref()
			&& self.state().by_id.contains_key(id)
		{
			return None;
		}
		let chat = self.chat_of(&message);
		let conversation = self.conversation_for(&chat).await;
		let entry = self.entry_for(message, &chat, None).await;
		let mut state = self.state();
		// It may have arrived while this one was being decrypted.
		if entry.id.as_ref().is_some_and(|id| state.by_id.contains_key(id)) {
			return None;
		}
		let reference = state.create(entry);
		state.append(reference);
		let entry = state.entries[&reference].clone();
		state.touch(&chat, entry.at, &entry.body, !entry.mine);
		let conversation = state.book.get(&chat).cloned().unwrap_or(conversation);
		Some(Incoming { entry, conversation })
	}

	/// Fetches how far each member of a chat has read, for the read counts
	/// of our own messages there.
	pub async fn load_reads(&self, chat_mid: &str) -> ServiceResult<()> {
		let positions = self.client.talk().get_read_positions(chat_mid).await?;
		for (member, message_id) in positions {
			self.record_read(chat_mid, &member, message_id);
		}
		Ok(())
	}

	/// Notes that `reader` read up to `message_id` in a chat. False when it
	/// changes nothing.
	pub fn record_read(&self, chat_mid: &str, reader: &str, message_id: i64) -> bool {
		if reader == self.me_mid || reader.is_empty() {
			return false;
		}
		let mut state = self.state();
		let position =
			state.reads.entry(chat_mid.to_string()).or_default().entry(reader.to_string()).or_insert(0);
		if *position >= message_id {
			return false;
		}
		*position = message_id;
		true
	}

	/// How many others have read one of our own messages; `None` for
	/// someone else's, or one LINE has no id for yet.
	pub fn read_count(&self, entry: &Entry) -> Option<u32> {
		if !entry.mine {
			return None;
		}
		let id: i64 = entry.id.as_deref()?.parse().ok()?;
		let state = self.state();
		let readers =
			state.reads.get(&entry.chat_mid).map_or(0, |r| r.values().filter(|at| **at >= id).count());
		Some(readers as u32)
	}

	/// The read counts of our own messages in a chat, by `ref`.
	pub fn read_counts(&self, chat_mid: &str) -> Vec<(u64, u32)> {
		let mine: Vec<Entry> = self.messages(chat_mid).into_iter().filter(|e| e.mine).collect();
		mine.iter().filter_map(|e| Some((e.reference, self.read_count(e)?))).collect()
	}

	/// Listens for messages until the task is dropped: each new one is
	/// handed to `on_message`, failures to `on_error`.
	pub async fn listen(&self, on_message: impl Fn(Incoming), on_error: impl Fn(String)) {
		let on_event = |event| {
			if let Event::Message(incoming) = event {
				on_message(*incoming);
			}
		};
		self.listen_events(on_event, on_error).await;
	}

	/// Listens for messages and read receipts until the task is dropped.
	pub async fn listen_events(&self, on_event: impl Fn(Event), on_error: impl Fn(String)) {
		let mut poller = self.client.poller();
		loop {
			match poller.next().await {
				Ok(op) => match op.r#type {
					Some(OpType::RECEIVE_MESSAGE | OpType::SEND_MESSAGE) => {
						if let Some(message) = op.message
							&& let Some(incoming) = self.receive(message).await
						{
							on_event(Event::Message(Box::new(incoming)));
						}
					}
					Some(OpType::NOTIFIED_READ_MESSAGE) => {
						let (chat, reader) = (op.param1.unwrap_or_default(), op.param2.unwrap_or_default());
						// A 1:1 chat is filed under the other person, who is the reader.
						let chat = if chat.starts_with(['c', 'r']) { chat } else { reader.clone() };
						let message_id = op.param3.and_then(|id| id.parse().ok());
						if let Some(message_id) = message_id
							&& self.record_read(&chat, &reader, message_id)
						{
							on_event(Event::Read { chat_mid: chat });
						}
					}
					_ => {}
				},
				Err(e) => {
					on_error(format!("Receiving messages failed: {e}"));
					tokio::time::sleep(Duration::from_secs(5)).await;
				}
			}
		}
	}
}

fn now_ms() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// The media type of downloaded content: from its first bytes, else its
/// file name, else the kind of message.
pub fn sniff(data: &[u8], file_name: &str, content_type: &str) -> &'static str {
	let at = |range: std::ops::Range<usize>| data.get(range).unwrap_or_default();
	if data.starts_with(&[0xff, 0xd8, 0xff]) {
		return "image/jpeg";
	}
	if data.starts_with(b"\x89PNG") {
		return "image/png";
	}
	if data.starts_with(b"GIF8") {
		return "image/gif";
	}
	if data.starts_with(b"RIFF") && at(8..12) == b"WEBP" {
		return "image/webp";
	}
	if data.starts_with(b"RIFF") && at(8..12) == b"WAVE" {
		return "audio/wav";
	}
	if at(4..8) == b"ftyp" {
		return match at(8..12) {
			b"qt  " => "video/quicktime",
			b"M4A " => "audio/mp4",
			_ if content_type == "AUDIO" => "audio/mp4",
			_ => "video/mp4",
		};
	}
	if data.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
		return "video/webm";
	}
	if data.starts_with(b"OggS") {
		return "audio/ogg";
	}
	if data.starts_with(b"ID3") || data.starts_with(&[0xff, 0xfb]) {
		return "audio/mpeg";
	}
	if data.starts_with(b"%PDF") {
		return "application/pdf";
	}
	let extension = file_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
	match extension.as_str() {
		"txt" => "text/plain",
		"zip" => "application/zip",
		"pdf" => "application/pdf",
		"m4a" => "audio/mp4",
		"aac" => "audio/aac",
		_ => "application/octet-stream",
	}
}

/// A file extension for a media type, for download names.
pub fn extension(mime: &str) -> &'static str {
	match mime {
		"image/jpeg" => "jpg",
		"image/png" => "png",
		"image/gif" => "gif",
		"image/webp" => "webp",
		"video/mp4" => "mp4",
		"video/webm" => "webm",
		"video/quicktime" => "mov",
		"audio/mpeg" => "mp3",
		"audio/mp4" | "audio/x-m4a" => "m4a",
		"audio/aac" => "aac",
		"audio/ogg" => "ogg",
		"audio/wav" => "wav",
		"audio/webm" => "weba",
		"application/pdf" => "pdf",
		"application/zip" => "zip",
		"text/plain" => "txt",
		_ => "bin",
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sanitizes_untrusted_text() {
		assert_eq!(sanitize("a\u{1b}[31mred\u{1b}[0m\tb\r\nc\u{7}"), "ared  b\nc");
		assert_eq!(sanitize("x\u{1b}]0;title\u{7}y"), "xy");
		assert_eq!(sanitize("中文 ✓"), "中文 ✓");
	}

	#[test]
	fn describes_content() {
		let meta: BTreeMap<String, String> =
			[("FILE_NAME".to_string(), "a.pdf".to_string()), ("STKTXT".to_string(), "hi".to_string())].into();
		assert_eq!(describe("NONE", Some("hello"), None), "hello");
		assert_eq!(describe("IMAGE", None, None), "[Image]");
		assert_eq!(describe("FILE", None, Some(&meta)), "[File: a.pdf]");
		assert_eq!(describe("STICKER", None, Some(&meta)), "[Sticker: hi]");
		assert_eq!(describe("WHATEVER", Some("t"), None), "[whatever] t");
	}

	#[test]
	fn reads_stickers() {
		let meta: BTreeMap<String, String> =
			[("STKID".to_string(), "52002734".to_string()), ("STKOPT".to_string(), "A S".to_string())].into();
		assert_eq!(
			sticker_of("STICKER", Some(&meta)),
			Some(Sticker { id: "52002734".into(), animated: true })
		);
		assert_eq!(sticker_of("IMAGE", Some(&meta)), None);
		let bad: BTreeMap<String, String> = [("STKID".to_string(), "../x".to_string())].into();
		assert_eq!(sticker_of("STICKER", Some(&bad)), None);
	}

	#[test]
	fn sniffs_media_types() {
		assert_eq!(sniff(&[0xff, 0xd8, 0xff, 0xe0], "", "IMAGE"), "image/jpeg");
		assert_eq!(sniff(b"\0\0\0\x20ftypisom", "", "VIDEO"), "video/mp4");
		assert_eq!(sniff(b"\0\0\0\x20ftypM4A ", "", "AUDIO"), "audio/mp4");
		assert_eq!(sniff(b"hello", "notes.TXT", "FILE"), "text/plain");
		assert_eq!(sniff(b"hello", "x", "FILE"), "application/octet-stream");
		assert_eq!(media_kind("image/gif"), MediaKind::Gif);
		assert_eq!(media_kind("application/pdf"), MediaKind::File);
	}

	#[test]
	fn keeps_logs_ordered_and_bounded() {
		let mut state = State::default();
		let entry = |id: &str, at: i64| Entry {
			reference: 0,
			chat_mid: "c1".into(),
			id: Some(id.into()),
			at,
			sender_mid: "u2".into(),
			sender: "B".into(),
			body: id.into(),
			content_type: "NONE".into(),
			mine: false,
			edited: false,
			sticker: None,
			reply_to_id: None,
			message: Message::default(),
		};
		let late = state.create(entry("late", 20));
		state.append(late);
		let early = state.create(entry("early", 10));
		state.append(early);
		let bodies: Vec<String> = state.messages("c1").into_iter().map(|e| e.body).collect();
		assert_eq!(bodies, ["early", "late"]);
		for i in 0..REF_LIMIT {
			let r = state.create(entry(&format!("m{i}"), 30 + i as i64));
			state.append(r);
		}
		assert_eq!(state.entries.len(), REF_LIMIT);
		assert!(!state.by_id.contains_key("early"));
		assert_eq!(state.messages("c1").len(), LOG_LIMIT);
	}

	#[test]
	fn counts_readers_of_our_messages() {
		let client = Client::builder(linerust::Device::DesktopMac)
			.storage(linerust::MemoryStorage::default())
			.build()
			.unwrap();
		let service = ChatService::new(client);
		let entry = |id: &str, mine: bool| Entry {
			reference: 0,
			chat_mid: "c1".into(),
			id: Some(id.into()),
			at: 0,
			sender_mid: String::new(),
			sender: String::new(),
			body: String::new(),
			content_type: "NONE".into(),
			mine,
			edited: false,
			sticker: None,
			reply_to_id: None,
			message: Message::default(),
		};
		let refs: Vec<u64> = {
			let mut state = service.state();
			[entry("100", true), entry("200", true), entry("150", false)]
				.into_iter()
				.map(|e| {
					let reference = state.create(e);
					state.append(reference);
					reference
				})
				.collect()
		};
		assert_eq!(service.read_counts("c1"), vec![(refs[0], 0), (refs[1], 0)]);
		assert!(service.record_read("c1", "u1", 150));
		assert!(!service.record_read("c1", "u1", 120), "an older position changes nothing");
		assert!(service.record_read("c1", "u2", 250));
		assert_eq!(service.read_counts("c1"), vec![(refs[0], 2), (refs[1], 1)]);
		assert_eq!(service.read_count(&service.entry(refs[2]).unwrap()), None, "not ours");
		assert_eq!(service.message_dto(&service.entry(refs[1]).unwrap())["readCount"], 1);
		service.state().set_picture("", Some("/0hpic".into()));
		assert_eq!(service.message_dto(&service.entry(refs[2]).unwrap())["senderPicture"], "/0hpic");
		assert!(
			service.message_dto(&service.entry(refs[0]).unwrap()).get("senderPicture").is_none(),
			"not for our own"
		);
	}
}
