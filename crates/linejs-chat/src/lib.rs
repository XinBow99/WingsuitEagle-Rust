//! The LINE data behind the web and desktop clients, as WingsuitEagle's
//! `ChatService`:
//! the chat list, display names, per-chat message logs with short `ref`
//! numbers, sending, read receipts, reactions, mentions, announcements,
//! and the live message stream.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use linerust::thrift::Protocol;
use linerust::types::{
	ChatRoomAnnouncement, ChatRoomAnnouncementContents, ContentType, Message, MessageReactionType, OpType,
	Pb1_EnumC13015h6, Pb1_X2, createChatRoomAnnouncement_args, getChatRoomAnnouncements_args,
	removeChatRoomAnnouncement_args,
};
use linerust::{Client, MediaKind, SendMessage, TALK_PATH, UploadMedia};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Characters of a replied-to message quoted in a reply.
const QUOTE_LIMIT: usize = 140;
/// Messages kept per chat.
const LOG_LIMIT: usize = 500;
/// Messages that keep a `ref`.
const REF_LIMIT: usize = 2000;
/// What a message that was taken back shows.
pub const UNSENT: &str = "[Unsent]";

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
	/// An unread message mentions us.
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub mentioned: bool,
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
	/// Someone reacted to a message, or took a reaction back.
	Reaction(Box<Entry>),
	/// A message was taken back.
	Unsent(Box<Entry>),
}

/// A mention in a message we send: whom, and where in the text, in UTF-16
/// code units as LINE counts them (`end` exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Mention {
	pub mid: String,
	pub start: usize,
	pub end: usize,
}

/// A chat member, for mentions.
#[derive(Debug, Clone, Serialize)]
pub struct Member {
	pub mid: String,
	pub name: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub picture: Option<String>,
}

/// A chat's announcement: a message pinned to the top of the chat.
#[derive(Debug, Clone, Serialize)]
pub struct Announcement {
	pub seq: i64,
	pub text: String,
	/// The announced message, when the announcement links to one.
	#[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
	pub message_id: Option<String>,
	#[serde(rename = "creatorMid")]
	pub creator_mid: String,
	pub creator: String,
	/// Epoch milliseconds.
	pub at: i64,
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
	/// Per message id: each user's reaction.
	reactions: HashMap<String, BTreeMap<String, MessageReactionType>>,
	/// Ids of messages taken back.
	unsent: HashSet<String>,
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
			mentioned: false,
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
		self.note_reactions(&entry);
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

	fn entry_by_id(&self, id: &str) -> Option<Entry> {
		self.by_id.get(id).and_then(|r| self.entries.get(r)).cloned()
	}

	/// Takes a message's reactions as LINE last sent them.
	fn note_reactions(&mut self, entry: &Entry) {
		let Some(id) = &entry.id else { return };
		let reactions: BTreeMap<String, MessageReactionType> = entry
			.message
			.reactions
			.iter()
			.flatten()
			.filter_map(|r| {
				let kind = r.reaction_type.as_ref()?.predefined_reaction_type?;
				Some((r.from_user_mid.clone().filter(|m| !m.is_empty())?, kind))
			})
			.filter(|(_, kind)| reaction_name(*kind).is_some())
			.collect();
		if reactions.is_empty() {
			self.reactions.remove(id);
		} else {
			self.reactions.insert(id.clone(), reactions);
		}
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

/// The mentions in a message's text, in order: each mentioned stretch of
/// text (such as `@Bob`), and whom: a mid, or `None` for everyone. LINE
/// gives the stretches in UTF-16 code units, in the `MENTION` metadata.
pub fn mentions_of(message: &Message) -> Vec<(String, Option<String>)> {
	let Some(text) = message.text.as_deref() else { return Vec::new() };
	let Some(raw) = message.content_metadata.as_ref().and_then(|m| m.get("MENTION")) else {
		return Vec::new();
	};
	let Ok(parsed) = serde_json::from_str::<Value>(raw) else { return Vec::new() };
	let units: Vec<u16> = text.encode_utf16().collect();
	let mut found: Vec<(usize, String, Option<String>)> = Vec::new();
	for mention in parsed["MENTIONEES"].as_array().into_iter().flatten() {
		let offset = |key: &str| {
			let value = &mention[key];
			value.as_str().and_then(|s| s.parse().ok()).or_else(|| value.as_u64().map(|n| n as usize))
		};
		let (Some(start), Some(end)) = (offset("S"), offset("E")) else { continue };
		if start >= end || end > units.len() {
			continue;
		}
		let mid = mention["M"].as_str().filter(|m| !m.is_empty()).map(str::to_string);
		if mid.is_none() && mention.get("A").is_none() {
			continue;
		}
		found.push((start, sanitize(&String::from_utf16_lossy(&units[start..end])), mid));
	}
	found.sort_by_key(|(start, ..)| *start);
	found.into_iter().map(|(_, text, mid)| (text, mid)).collect()
}

/// The `MENTION` metadata for mentions in `text`; `None` if there are none
/// or one does not fit the text.
pub fn mention_metadata(text: &str, mentions: &[Mention]) -> Option<String> {
	let len = text.encode_utf16().count();
	if mentions.is_empty() || mentions.iter().any(|m| m.start >= m.end || m.end > len || m.mid.is_empty()) {
		return None;
	}
	let mentionees: Vec<Value> = mentions
		.iter()
		.map(|m| json!({ "S": m.start.to_string(), "E": m.end.to_string(), "M": m.mid }))
		.collect();
	Some(json!({ "MENTIONEES": mentionees }).to_string())
}

/// The reaction a reaction operation sets, from its JSON `param2`
/// (`{"chatMid": …, "curr": {"predefinedReactionType": 3}}`); `None` when
/// it takes the reaction back.
pub fn reaction_in(param: &str) -> Option<MessageReactionType> {
	let parsed: Value = serde_json::from_str(param).ok()?;
	let value = parsed["curr"]["predefinedReactionType"].as_i64()?;
	let kind = MessageReactionType::from_i32(i32::try_from(value).ok()?);
	reaction_name(kind).map(|_| kind)
}

/// The message id in an announcement's `line://nv/chatMsg?…&messageId=…`
/// link.
fn linked_message_id(link: &str) -> Option<String> {
	let query = link.split_once('?')?.1;
	query
		.split('&')
		.find_map(|pair| pair.strip_prefix("messageId="))
		.filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
		.map(str::to_string)
}

/// The name of one of the six reactions; `None` for anything else.
pub fn reaction_name(kind: MessageReactionType) -> Option<&'static str> {
	kind.name().filter(|name| REACTIONS.contains(name))
}

/// A reaction by name; `UNDO` takes ours back.
pub fn reaction(name: &str) -> Option<MessageReactionType> {
	Some(match name {
		"UNDO" => MessageReactionType::UNDO,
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
	/// A message taken back keeps its place but shows only [`UNSENT`], with
	/// `unsent` set.
	pub fn message_dto(&self, entry: &Entry) -> Value {
		let read_count = self.read_count(entry);
		let unsent = self.is_unsent(entry);
		let mut dto = json!({
			"ref": entry.reference,
			"chatMid": entry.chat_mid,
			"at": entry.at,
			"senderMid": entry.sender_mid,
			"sender": entry.sender,
			"body": if unsent { UNSENT } else { &entry.body },
			"contentType": entry.content_type,
			"mine": entry.mine,
			"edited": entry.edited,
			"media": entry.has_media() && !unsent,
		});
		if unsent {
			dto["unsent"] = json!(true);
		} else {
			if entry.content_type == "FILE" {
				let meta = |key: &str| {
					entry.message.content_metadata.as_ref().and_then(|m| m.get(key)).filter(|v| !v.is_empty())
				};
				if let Some(name) = meta("FILE_NAME") {
					dto["fileName"] = json!(sanitize(name));
				}
				if let Some(size) = meta("FILE_SIZE").and_then(|s| s.parse::<u64>().ok()) {
					dto["fileSize"] = json!(size);
				}
			}
			let reactions = self.reactions_dto(entry);
			if reactions.as_array().is_some_and(|r| !r.is_empty()) {
				dto["reactions"] = reactions;
			}
			let mentions: Vec<Value> = mentions_of(&entry.message)
				.into_iter()
				.map(|(text, mid)| {
					let me = mid.as_deref().is_none_or(|m| m == self.me_mid);
					json!({ "text": text, "mid": mid, "me": me })
				})
				.collect();
			if !mentions.is_empty() {
				dto["mentions"] = json!(mentions);
			}
		}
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
		if let Some(sticker) = entry.sticker.as_ref().filter(|_| !unsent) {
			dto["sticker"] = json!({ "id": sticker.id, "animated": sticker.animated });
		}
		if let Some(id) = entry.reply_to_id.as_ref().filter(|_| !unsent) {
			let mut reply = json!({ "id": id });
			if let Some(original) = self.entry_by_id(id) {
				let body = if self.is_unsent(&original) {
					reply["unsent"] = json!(true);
					UNSENT.to_string()
				} else if original.body.chars().count() > QUOTE_LIMIT {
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

	/// Whether a message was taken back.
	pub fn is_unsent(&self, entry: &Entry) -> bool {
		entry.id.as_ref().is_some_and(|id| self.state().unsent.contains(id))
	}

	/// A message's reactions, in [`REACTIONS`] order: each kind with how
	/// many chose it, whether we did, and the names of the others who did.
	pub fn reactions_dto(&self, entry: &Entry) -> Value {
		let state = self.state();
		let Some(reactions) = entry.id.as_ref().and_then(|id| state.reactions.get(id)) else {
			return json!([]);
		};
		let list: Vec<Value> = REACTIONS
			.iter()
			.filter_map(|name| {
				let who: Vec<&String> = reactions
					.iter()
					.filter(|(_, kind)| reaction_name(**kind) == Some(name))
					.map(|(m, _)| m)
					.collect();
				if who.is_empty() {
					return None;
				}
				let names: Vec<String> = who
					.iter()
					.filter(|m| ***m != self.me_mid)
					.map(|m| state.names.get(*m).cloned().unwrap_or_else(|| short_mid(m)))
					.collect();
				let mine = who.iter().any(|m| **m == self.me_mid);
				Some(json!({ "type": name, "count": who.len(), "mine": mine, "names": names }))
			})
			.collect();
		json!(list)
	}

	/// Notes that `user` reacted to a message, or took it back (`None`).
	/// Returns the message, if it is known.
	pub fn record_reaction(
		&self,
		message_id: &str,
		user: &str,
		kind: Option<MessageReactionType>,
	) -> Option<Entry> {
		let mut state = self.state();
		match kind.filter(|k| reaction_name(*k).is_some()) {
			Some(kind) => {
				state.reactions.entry(message_id.to_string()).or_default().insert(user.to_string(), kind);
			}
			None => {
				if let Some(reactions) = state.reactions.get_mut(message_id) {
					reactions.remove(user);
					if reactions.is_empty() {
						state.reactions.remove(message_id);
					}
				}
			}
		}
		state.entry_by_id(message_id)
	}

	/// Notes that a message was taken back. Returns it, if it is known; a
	/// chat whose newest message it was shows [`UNSENT`] in the list.
	pub fn record_unsent(&self, message_id: &str) -> Option<Entry> {
		let mut state = self.state();
		state.unsent.insert(message_id.to_string());
		state.reactions.remove(message_id);
		let entry = state.entry_by_id(message_id)?;
		let newest = state.logs.get(&entry.chat_mid).and_then(|log| log.last()) == Some(&entry.reference);
		if newest && let Some(conversation) = state.book.get_mut(&entry.chat_mid) {
			conversation.last_text = Some(UNSENT.into());
		}
		Some(entry)
	}

	/// Whether a message from someone else mentions us, by name or as
	/// everyone.
	pub fn mentions_me(&self, entry: &Entry) -> bool {
		!entry.mine
			&& mentions_of(&entry.message)
				.iter()
				.any(|(_, mid)| mid.as_deref().is_none_or(|m| m == self.me_mid))
	}

	pub fn entry_by_id(&self, id: &str) -> Option<Entry> {
		self.state().entry_by_id(id)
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
		// An E2EE file keeps its name in the encrypted payload, not in the
		// metadata; without it the file shows as a bare `[File]`.
		let has_name = message
			.content_metadata
			.as_ref()
			.is_some_and(|m| m.get("FILE_NAME").is_some_and(|n| !n.is_empty()));
		if content_type == "FILE" && !has_name && message.chunks.as_ref().is_some_and(|c| !c.is_empty()) {
			match self.client.e2ee().decrypt_payload(&message).await {
				Ok(payload) => {
					if let Some(name) = payload["fileName"].as_str().filter(|n| !n.is_empty()) {
						message
							.content_metadata
							.get_or_insert_default()
							.insert("FILE_NAME".into(), name.to_string());
					}
				}
				Err(e) => eprintln!("file name of {:?}: {e}", message.id),
			}
		}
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
			if existing.is_some() {
				state.note_reactions(&entry);
			}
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
		self.send_text_with(chat_mid, text, reply_to, &[]).await
	}

	/// Sends a text message that may mention chat members. Mentions that do
	/// not fit the text are refused.
	pub async fn send_text_with(
		&self,
		chat_mid: &str,
		text: &str,
		reply_to: Option<&str>,
		mentions: &[Mention],
	) -> ServiceResult<Entry> {
		let mention = match mentions {
			[] => None,
			_ => Some(
				mention_metadata(text, mentions)
					.ok_or_else(|| ServiceError::new(400, "A mention does not fit the text."))?,
			),
		};
		self.conversation_for(chat_mid).await;
		let mut msg = SendMessage::text(chat_mid, text);
		if let Some(id) = reply_to {
			msg = msg.reply_to(id);
		}
		if let Some(mention) = &mention {
			msg.content_metadata.insert("MENTION".into(), mention.clone());
		}
		let sent = self.client.talk().send_message(msg).await?;
		let mut entry = self.entry_for(sent, chat_mid, Some(sanitize(text))).await;
		if let Some(existing) = entry.id.as_deref().and_then(|id| self.entry_by_id(id)) {
			return Ok(existing);
		}
		// The echo of an encrypted message may lack the text and metadata.
		entry.message.text.get_or_insert_with(|| text.to_string());
		if let Some(mention) = mention {
			entry.message.content_metadata.get_or_insert_default().entry("MENTION".into()).or_insert(mention);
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
		self.record_unsent(id);
		Ok(())
	}

	/// Marks a chat read up to its newest message from someone else.
	pub async fn mark_read(&self, chat_mid: &str) -> ServiceResult<()> {
		let last = {
			let mut state = self.state();
			if let Some(c) = state.book.get_mut(chat_mid) {
				c.unread = 0;
				c.mentioned = false;
			}
			// A read receipt for one of our own messages is ILLEGAL_ARGUMENT.
			state.messages(chat_mid).into_iter().rev().find(|e| !e.mine && e.id.is_some())
		};
		if let Some(id) = last.and_then(|e| e.id) {
			self.client.talk().send_chat_checked(chat_mid, &id).await?;
		}
		Ok(())
	}

	/// A group's members other than us, by name, for mentions. Names not
	/// known yet are fetched in batches and remembered.
	pub async fn members(&self, chat_mid: &str) -> ServiceResult<Vec<Member>> {
		if kind_of(chat_mid) != Kind::Group {
			return Err(ServiceError::new(400, "Only groups have members to mention."));
		}
		let res = self.client.talk().get_chats(&[chat_mid], true, false).await?;
		let mids: Vec<String> = res
			.chats
			.unwrap_or_default()
			.into_iter()
			.next()
			.and_then(|c| c.extra?.group_extra?.member_mids)
			.map(|m| m.into_keys().filter(|mid| *mid != self.me_mid).collect())
			.unwrap_or_default();
		let unknown: Vec<&str> = {
			let state = self.state();
			mids.iter().filter(|m| !state.names.contains_key(*m)).map(String::as_str).collect()
		};
		for batch in unknown.chunks(100) {
			// Names are a nicety: members still show by mid without them.
			let Ok(res) = self.client.talk().get_contacts_v2(batch).await else { continue };
			let mut state = self.state();
			for (mid, contact) in res.contacts.unwrap_or_default() {
				let Some(contact) = contact.contact else { continue };
				let name = contact.display_name_overridden.filter(|n| !n.is_empty()).or(contact.display_name);
				if let Some(name) = name.map(|n| sanitize(&n)).filter(|n| !n.is_empty()) {
					state.names.insert(mid.clone(), name);
				}
				state.set_picture(&mid, contact.picture_path);
			}
		}
		let state = self.state();
		let mut members: Vec<Member> = mids
			.into_iter()
			.map(|mid| Member {
				name: state.names.get(&mid).cloned().unwrap_or_else(|| short_mid(&mid)),
				picture: state.pictures.get(&mid).cloned(),
				mid,
			})
			.collect();
		members.sort_by(|a, b| {
			a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.mid.cmp(&b.mid))
		});
		Ok(members)
	}

	/// A group's announcements, newest first.
	pub async fn announcements(&self, chat_mid: &str) -> ServiceResult<Vec<Announcement>> {
		let args = getChatRoomAnnouncements_args { chat_room_mid: Some(chat_mid.to_string()) };
		let fetched: Vec<ChatRoomAnnouncement> =
			match self.client.call(TALK_PATH, Protocol::Compact, "getChatRoomAnnouncements", &args).await {
				Ok(list) => list,
				// No announcements can come back as no answer at all.
				Err(linerust::Error::EmptyResponse(_)) => Vec::new(),
				Err(e) => return Err(e.into()),
			};
		let mut announcements = Vec::with_capacity(fetched.len());
		for announcement in fetched {
			let Some(seq) = announcement.announcement_seq else { continue };
			let contents = announcement.contents.unwrap_or_default();
			let creator_mid = announcement.creator_mid.unwrap_or_default();
			announcements.push(Announcement {
				seq,
				text: sanitize(&contents.text.unwrap_or_default()),
				message_id: contents.link.as_deref().and_then(linked_message_id),
				creator: self.name_of(&creator_mid).await,
				creator_mid,
				at: announcement.created_time.unwrap_or_default(),
			});
		}
		announcements.sort_by_key(|a| std::cmp::Reverse((a.at, a.seq)));
		Ok(announcements)
	}

	/// Announces a text message in its group: it is pinned to the top of
	/// the chat for everyone.
	pub async fn announce(&self, entry: &Entry) -> ServiceResult<()> {
		if kind_of(&entry.chat_mid) != Kind::Group {
			return Err(ServiceError::new(400, "Only messages in groups can be announced."));
		}
		if entry.content_type != "NONE" || self.is_unsent(entry) {
			return Err(ServiceError::new(400, "Only text messages can be announced."));
		}
		let id =
			entry.id.as_deref().ok_or_else(|| ServiceError::new(400, "This message cannot be announced."))?;
		let text = entry.message.text.clone().unwrap_or_else(|| entry.body.clone());
		// What linejs sends: the text, and a link back to the message.
		let args = createChatRoomAnnouncement_args {
			req_seq: Some(self.client.next_reqseq("talk").await?),
			chat_room_mid: Some(entry.chat_mid.clone()),
			r#type: Some(Pb1_X2::MESSAGE),
			contents: Some(ChatRoomAnnouncementContents {
				text: Some(text),
				link: Some(format!("line://nv/chatMsg?chatId={}&messageId={id}", entry.chat_mid)),
				..Default::default()
			}),
		};
		let _: ChatRoomAnnouncement =
			self.client.call(TALK_PATH, Protocol::Compact, "createChatRoomAnnouncement", &args).await?;
		Ok(())
	}

	/// Takes an announcement down.
	pub async fn remove_announcement(&self, chat_mid: &str, seq: i64) -> ServiceResult<()> {
		let args = removeChatRoomAnnouncement_args {
			req_seq: Some(self.client.next_reqseq("talk").await?),
			chat_room_mid: Some(chat_mid.to_string()),
			announcement_seq: Some(seq),
		};
		Ok(self.client.call_void(TALK_PATH, Protocol::Compact, "removeChatRoomAnnouncement", &args).await?)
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
		let mentioned = self.mentions_me(&entry);
		let mut state = self.state();
		// It may have arrived while this one was being decrypted.
		if entry.id.as_ref().is_some_and(|id| state.by_id.contains_key(id)) {
			return None;
		}
		let reference = state.create(entry);
		state.append(reference);
		let entry = state.entries[&reference].clone();
		state.touch(&chat, entry.at, &entry.body, !entry.mine);
		if mentioned && let Some(conversation) = state.book.get_mut(&chat) {
			conversation.mentioned = true;
		}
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
		self.readers(entry).map(|readers| readers.len() as u32)
	}

	/// Who has read one of our own messages, by mid, sorted; `None` for
	/// someone else's, or one LINE has no id for yet.
	pub fn readers(&self, entry: &Entry) -> Option<Vec<String>> {
		if !entry.mine {
			return None;
		}
		let id: i64 = entry.id.as_deref()?.parse().ok()?;
		let state = self.state();
		let mut readers: Vec<String> = state
			.reads
			.get(&entry.chat_mid)
			.map(|r| r.iter().filter(|(_, at)| **at >= id).map(|(mid, _)| mid.clone()).collect())
			.unwrap_or_default();
		readers.sort();
		Some(readers)
	}

	/// A user's or chat's profile picture path, if known.
	pub fn picture_of(&self, mid: &str) -> Option<String> {
		self.state().pictures.get(mid).cloned()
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
					// `param1` the message id, `param2` JSON with the new
					// reaction as `curr`, `param3` who (ours: no `param3`).
					Some(kind @ (OpType::NOTIFIED_SEND_REACTION | OpType::SEND_REACTION)) => {
						let user = match kind {
							OpType::SEND_REACTION => Some(self.me_mid.clone()),
							_ => op.param3.filter(|m| !m.is_empty()),
						};
						if let (Some(id), Some(user)) = (op.param1, user) {
							let reaction = reaction_in(op.param2.as_deref().unwrap_or_default());
							if let Some(entry) = self.record_reaction(&id, &user, reaction) {
								on_event(Event::Reaction(Box::new(entry)));
							}
						}
					}
					// `param1` the chat, `param2` the message id.
					Some(OpType::NOTIFIED_DESTROY_MESSAGE | OpType::DESTROY_MESSAGE) => {
						if let Some(entry) = op.param2.and_then(|id| self.record_unsent(&id)) {
							on_event(Event::Unsent(Box::new(entry)));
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
		assert_eq!(service.readers(&service.entry(refs[0]).unwrap()), Some(vec!["u1".into(), "u2".into()]));
		assert_eq!(service.readers(&service.entry(refs[1]).unwrap()), Some(vec!["u2".into()]));
		assert_eq!(service.readers(&service.entry(refs[2]).unwrap()), None, "not ours");
		assert_eq!(service.read_count(&service.entry(refs[2]).unwrap()), None, "not ours");
		assert_eq!(service.message_dto(&service.entry(refs[1]).unwrap())["readCount"], 1);
		service.state().set_picture("", Some("/0hpic".into()));
		assert_eq!(service.message_dto(&service.entry(refs[2]).unwrap())["senderPicture"], "/0hpic");
		assert!(
			service.message_dto(&service.entry(refs[0]).unwrap()).get("senderPicture").is_none(),
			"not for our own"
		);
	}

	fn test_service() -> ChatService {
		let client = Client::builder(linerust::Device::DesktopMac)
			.storage(linerust::MemoryStorage::default())
			.build()
			.unwrap();
		ChatService::new(client)
	}

	/// Adds a message to chat `c1`; its id is `id`.
	fn add(service: &ChatService, id: &str, mine: bool, message: Message) -> u64 {
		let entry = Entry {
			reference: 0,
			chat_mid: "c1".into(),
			id: Some(id.into()),
			at: id.parse().unwrap_or(0),
			sender_mid: if mine { String::new() } else { "u9".into() },
			sender: String::new(),
			body: message.text.clone().unwrap_or_default(),
			content_type: "NONE".into(),
			mine,
			edited: false,
			sticker: None,
			reply_to_id: None,
			message,
		};
		let mut state = service.state();
		let reference = state.create(entry);
		state.append(reference);
		reference
	}

	#[test]
	fn reads_reaction_operations() {
		assert_eq!(
			reaction_in(r#"{"chatMid":"c1","curr":{"predefinedReactionType":3}}"#),
			Some(MessageReactionType::LOVE)
		);
		assert_eq!(reaction_in(r#"{"chatMid":"c1","curr":{"predefinedReactionType":1}}"#), None, "UNDO");
		assert_eq!(reaction_in(r#"{"chatMid":"c1"}"#), None, "no current reaction");
		assert_eq!(reaction_in("not json"), None);
	}

	#[test]
	fn finds_announced_messages() {
		assert_eq!(linked_message_id("line://nv/chatMsg?chatId=c1&messageId=123"), Some("123".into()));
		assert_eq!(linked_message_id("line://nv/chatMsg?chatId=c1"), None);
		assert_eq!(linked_message_id("https://example.com/?messageId=../x"), None);
	}

	#[test]
	fn mentions_count_utf16() {
		// "😀" is two UTF-16 units: "@Bob" starts at 3.
		let text = "😀 @Bob hi";
		let mentions = [Mention { mid: "u1".into(), start: 3, end: 7 }];
		let metadata = mention_metadata(text, &mentions).unwrap();
		let message = Message {
			text: Some(text.into()),
			content_metadata: Some([("MENTION".to_string(), metadata)].into()),
			..Default::default()
		};
		assert_eq!(mentions_of(&message), vec![("@Bob".to_string(), Some("u1".to_string()))]);
		assert_eq!(mention_metadata(text, &[Mention { mid: "u1".into(), start: 3, end: 99 }]), None);
		let everyone = Message {
			text: Some("@All".into()),
			content_metadata: Some(
				[("MENTION".to_string(), r#"{"MENTIONEES":[{"S":"0","E":"4","A":"1"}]}"#.to_string())].into(),
			),
			..Default::default()
		};
		assert_eq!(mentions_of(&everyone), vec![("@All".to_string(), None)]);
	}

	#[test]
	fn tracks_reactions_and_unsends() {
		let service = test_service();
		let reacted = Message {
			reactions: Some(vec![linerust::types::Reaction {
				from_user_mid: Some("u2".into()),
				reaction_type: Some(linerust::types::ReactionType {
					predefined_reaction_type: Some(MessageReactionType::NICE),
				}),
				..Default::default()
			}]),
			..Default::default()
		};
		let first = add(&service, "100", false, reacted);
		let second = add(&service, "200", false, Message { text: Some("bye".into()), ..Default::default() });
		let dto = |r: u64| service.message_dto(&service.entry(r).unwrap());
		assert_eq!(
			dto(first)["reactions"],
			json!([{ "type": "NICE", "count": 1, "mine": false, "names": ["u2"] }])
		);

		// Ours ("" in tests) and a second NICE; then u2 takes theirs back.
		assert!(service.record_reaction("100", "", Some(MessageReactionType::LOVE)).is_some());
		assert!(service.record_reaction("100", "u3", Some(MessageReactionType::NICE)).is_some());
		service.record_reaction("100", "u2", None);
		assert_eq!(
			dto(first)["reactions"],
			json!([
				{ "type": "NICE", "count": 1, "mine": false, "names": ["u3"] },
				{ "type": "LOVE", "count": 1, "mine": true, "names": [] }
			])
		);
		assert!(service.record_reaction("999", "u2", Some(MessageReactionType::NICE)).is_none(), "unknown");

		service.state().upsert("c1", None, None).last_text = Some("bye".into());
		assert!(service.record_unsent("200").is_some());
		let unsent = dto(second);
		assert_eq!((unsent["unsent"].clone(), unsent["body"].clone()), (json!(true), json!(UNSENT)));
		assert_eq!(
			service.conversation("c1").unwrap().last_text.as_deref(),
			Some(UNSENT),
			"it was the newest"
		);
		service.record_unsent("100");
		assert!(dto(first).get("reactions").is_none(), "an unsent message has none");
		assert_eq!(service.conversation("c1").unwrap().last_text.as_deref(), Some(UNSENT));
	}
}
