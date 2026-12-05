//! A small chat client in the terminal: lists your friends and groups,
//! sends messages and files to one, and shows incoming messages.
//!
//! ```sh
//! cargo run -p linejs --example chat
//! ```
//!
//! The session and E2EE keys come from `storage.json`, as `qr_login` saves
//! them. Commands:
//!
//! - `3` — chat with entry 3 of the list
//! - any other text — send it to the current chat
//! - `/file <path>` — send a file (image, video, audio, or any file)
//! - `/list [text]` — show the list again, optionally only names with text
//! - `/quit`

mod shared;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use linejs::types::{ContentType, MIDType, Message, OpType, Pb1_Z2};
use linejs::{Client, UploadMedia};
use tokio::io::{AsyncBufReadExt, BufReader};

/// Someone or some chat to write to.
struct Entry {
	mid: String,
	name: String,
	kind: &'static str,
}

#[tokio::main]
async fn main() -> linejs::Result<()> {
	let client = shared::open_session().await?;
	let me = client.profile().unwrap_or_default();
	println!("logged in as {}", me.display_name.as_deref().unwrap_or("?"));

	let mut friends = client.fetch_friends().await?;
	friends.sort_by_key(|f| f.display_name.to_lowercase());
	let mut chats = client.fetch_joined_chats().await?;
	chats.sort_by_key(|c| c.chat_name.clone().unwrap_or_default().to_lowercase());

	let mut entries: Vec<Entry> =
		friends.into_iter().map(|f| Entry { mid: f.mid, name: f.display_name, kind: "friend" }).collect();
	entries.extend(chats.into_iter().filter_map(|c| {
		Some(Entry {
			mid: c.chat_mid?,
			name: c.chat_name.unwrap_or_default(),
			kind: if c.r#type == Some(Pb1_Z2::ROOM) { "room" } else { "group" },
		})
	}));
	let names: Arc<HashMap<String, String>> =
		Arc::new(entries.iter().map(|e| (e.mid.clone(), e.name.clone())).collect());
	print_list(&entries, None);
	println!("type a number to pick a chat, then write; /file <path>, /list [text], /quit");

	tokio::spawn(receive(client.clone(), names.clone()));

	let mut current: Option<usize> = None;
	let mut lines = BufReader::new(tokio::io::stdin()).lines();
	while let Some(line) = lines.next_line().await? {
		let line = line.trim();
		if line.is_empty() {
			continue;
		}
		if line == "/quit" {
			break;
		}
		if let Some(filter) = line.strip_prefix("/list") {
			print_list(&entries, Some(filter.trim()).filter(|f| !f.is_empty()));
			continue;
		}
		if let Ok(n) = line.parse::<usize>() {
			match entries.get(n.wrapping_sub(1)) {
				Some(entry) => {
					current = Some(n - 1);
					println!("-> now chatting with {} ({})", entry.name, entry.kind);
				}
				None => println!("no entry {n}; /list shows them"),
			}
			continue;
		}
		let Some(entry) = current.map(|i| &entries[i]) else {
			println!("pick a chat first: type its number");
			continue;
		};
		let result = match line.strip_prefix("/file ") {
			Some(path) => send_file(&client, &entry.mid, Path::new(path.trim().trim_matches('"'))).await,
			// Sent in the clear unless the chat requires E2EE, then encrypted.
			None => client.talk().send_text(&entry.mid, line).await.map(|_| "sent".to_string()),
		};
		match result {
			Ok(done) => println!("   {done}"),
			Err(e) => println!("   failed: {e}"),
		}
	}
	Ok(())
}

fn print_list(entries: &[Entry], filter: Option<&str>) {
	let filter = filter.map(str::to_lowercase);
	for (i, entry) in entries.iter().enumerate() {
		if filter.as_ref().is_some_and(|f| !entry.name.to_lowercase().contains(f)) {
			continue;
		}
		println!("{:>4}. {} [{}] {}", i + 1, entry.name, entry.kind, entry.mid);
	}
}

async fn send_file(client: &Client, to: &str, path: &Path) -> linejs::Result<String> {
	let data = std::fs::read(path)?;
	let (kind, mime) = shared::media_kind(path);
	let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
	let upload = UploadMedia::new(to, kind, data).file_name(name).mime_type(mime);
	client.obs().send_media(upload).await?;
	Ok(format!("sent {kind:?}"))
}

/// Prints incoming messages, decrypted, until the program ends.
async fn receive(client: Client, names: Arc<HashMap<String, String>>) {
	let name_of = |mid: &str| names.get(mid).cloned().unwrap_or_else(|| mid.chars().take(9).collect());
	// From scratch: the first sync only learns the current revision.
	let mut poller = client.poller();
	loop {
		let op = match poller.next().await {
			Ok(op) => op,
			Err(e) => {
				eprintln!("receiving failed: {e}");
				tokio::time::sleep(std::time::Duration::from_secs(5)).await;
				continue;
			}
		};
		if op.r#type != Some(OpType::RECEIVE_MESSAGE) {
			continue;
		}
		let Some(mut msg) = op.message else { continue };
		if let Err(e) = client.e2ee().decrypt_message(&mut msg).await {
			eprintln!("cannot decrypt a message: {e}");
		}
		let from = name_of(msg.from.as_deref().unwrap_or("?"));
		let place = match msg.to_type {
			Some(MIDType::USER) | None => String::new(),
			Some(_) => format!("[{}] ", name_of(msg.to.as_deref().unwrap_or("?"))),
		};
		println!("<- {place}{from}: {}", describe(&msg));
	}
}

fn describe(msg: &Message) -> String {
	match (msg.content_type, msg.text.as_deref()) {
		(Some(ContentType::NONE) | None, Some(text)) => text.to_string(),
		(Some(kind), _) => format!("<{kind}>"),
		(None, None) => "<empty>".to_string(),
	}
}
