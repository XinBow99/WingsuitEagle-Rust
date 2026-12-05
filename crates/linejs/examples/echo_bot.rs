//! Replies "pong" to "ping", keeping its session in `storage.json`.
//!
//! ```sh
//! LINE_AUTH_TOKEN=... cargo run -p linejs --example echo_bot
//! ```
//!
//! The first run needs `LINE_AUTH_TOKEN` (a bare token, or the access and
//! refresh JWTs on two lines). Later runs reuse the token saved in
//! `storage.json`, which also keeps the refresh token and sync revisions.
//!
//! Chats with Letter Sealing (E2EE) on need the account's E2EE keys,
//! which only QR login hands over: run the `qr_login` example first.

use std::path::Path;

use linejs::types::{ContentType, OpType};
use linejs::{Client, Device, FileStorage, Storage, SyncState};

#[tokio::main]
async fn main() -> linejs::Result<()> {
	let storage = FileStorage::new("storage.json")?;
	let saved_token = storage.get_string("authToken")?;
	let saved_sync: Option<SyncState> =
		storage.get("syncState")?.and_then(|v| serde_json::from_value(v).ok());

	// The token works only with the device type it was issued to.
	let device = match storage.get_string("device")? {
		Some(name) => name.parse().unwrap_or(Device::DesktopWin),
		None => Device::DesktopWin,
	};
	let client = Client::builder(device).storage(storage).build()?;
	// Persist rotated and refreshed tokens.
	let c = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = c.storage().set("authToken", token.into()) {
			eprintln!("saving token: {e}");
		}
	});

	let token = match std::env::var("LINE_AUTH_TOKEN") {
		Ok(t) => t,
		Err(_) => saved_token.expect("set LINE_AUTH_TOKEN for the first run"),
	};
	let me = client.login_with_token(&token).await?;
	println!("logged in as {}", me.display_name.unwrap_or_default());

	let mut poller = client.poller_from(saved_sync.unwrap_or_default());
	loop {
		let op = match poller.next().await {
			Ok(op) => op,
			Err(e) => {
				eprintln!("poll failed: {e}");
				continue;
			}
		};
		client.storage().set("syncState", serde_json::to_value(poller.state())?)?;
		if op.r#type != Some(OpType::RECEIVE_MESSAGE) {
			continue;
		}
		let Some(mut msg) = op.message else { continue };
		// Letter Sealing chats send chunks; the keys come from QR login.
		if let Err(e) = client.e2ee().decrypt_message(&mut msg).await {
			eprintln!("cannot decrypt {}: {e}", msg.id.as_deref().unwrap_or("?"));
		}
		println!("{}: {}", msg.from.as_deref().unwrap_or("?"), msg.text.as_deref().unwrap_or("<no text>"));
		// E2EE images, videos, audio and files go to downloads/.
		if matches!(
			msg.content_type,
			Some(ContentType::IMAGE | ContentType::VIDEO | ContentType::AUDIO | ContentType::FILE)
		) {
			match client.obs().download_media(&msg).await {
				Ok(Some(file)) => {
					let name =
						Path::new(&file.file_name).file_name().map(|n| n.to_string_lossy().into_owned());
					let path = Path::new("downloads").join(format!(
						"{}-{}",
						msg.id.as_deref().unwrap_or("?"),
						name.unwrap_or_default()
					));
					let saved =
						std::fs::create_dir_all("downloads").and_then(|()| std::fs::write(&path, &file.data));
					match saved {
						Ok(()) => println!("saved {}", path.display()),
						Err(e) => eprintln!("saving {}: {e}", path.display()),
					}
				}
				Ok(None) => {}
				Err(e) => eprintln!("cannot download {}: {e}", msg.id.as_deref().unwrap_or("?")),
			}
		}
		if msg.text.as_deref() == Some("ping") {
			if let Err(e) = client.talk().reply_text(&msg, "pong").await {
				eprintln!("reply failed: {e}");
			}
		}
	}
}
