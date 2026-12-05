//! Shared by the examples: the encrypted session file, and file kinds.
#![allow(dead_code)]

use std::path::Path;

use linejs::{Client, Device, EncryptedFileStorage, FileState, MediaKind, Opened, Storage};

/// Where the examples keep the session: the auth token, the refresh token
/// and the E2EE keys, encrypted with a passphrase.
pub const SESSION_FILE: &str = "storage.json";
/// Set it to skip the passphrase prompt.
pub const PASSPHRASE_ENV: &str = "LINEJS_PROFILE_PASSPHRASE";

/// Opens the session file with a passphrase from `$LINEJS_PROFILE_PASSPHRASE`
/// or a prompt. A missing file is created and a plain one (from an older
/// version) is encrypted in place; both ask for the new passphrase twice.
pub fn open_storage() -> linejs::Result<EncryptedFileStorage> {
	let state = EncryptedFileStorage::state(SESSION_FILE)?;
	let passphrase = match std::env::var(PASSPHRASE_ENV) {
		Ok(passphrase) => passphrase,
		Err(_) if state == FileState::Encrypted => prompt("Passphrase for storage.json: ")?,
		Err(_) => {
			if state == FileState::Plain {
				println!("storage.json holds your session in the clear: choose a passphrase to encrypt it.");
			}
			let first = prompt("New passphrase for storage.json (8+ characters): ")?;
			linejs::secure_storage::check_passphrase(&first)?;
			if prompt("Repeat it: ")? != first {
				return Err(linejs::Error::InvalidArgument("the passphrases do not match".into()));
			}
			first
		}
	};
	let (storage, opened) = EncryptedFileStorage::open(SESSION_FILE, &passphrase)?;
	match opened {
		Opened::Migrated => println!("Encrypted storage.json. Keep the passphrase: it cannot be recovered."),
		Opened::Created => println!("Made an encrypted storage.json."),
		Opened::Unlocked => {}
	}
	Ok(storage)
}

fn prompt(text: &str) -> linejs::Result<String> {
	Ok(rpassword::prompt_password(text)?)
}

/// Logs in with the session `qr_login` saved, and keeps saving rotated
/// tokens there.
pub async fn open_session() -> linejs::Result<Client> {
	let storage = open_storage()?;
	let Some(token) = storage.get_string("authToken")? else {
		return Err(linejs::Error::InvalidArgument(
			"no session in storage.json: log in with the qr_login example first".into(),
		));
	};
	// The token works only with the device type it was issued to.
	let device = match storage.get_string("device")? {
		Some(name) => name.parse().unwrap_or(Device::DesktopWin),
		None => Device::DesktopWin,
	};
	let client = Client::builder(device).storage(storage).build()?;
	save_rotated_tokens(&client);
	client.login_with_token(&token).await?;
	Ok(client)
}

/// Persists rotated and refreshed tokens to the client's storage.
pub fn save_rotated_tokens(client: &Client) {
	let c = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = c.storage().set("authToken", token.into()) {
			eprintln!("saving token: {e}");
		}
	});
}

/// The kind of media message and MIME type for a file, by its extension.
pub fn media_kind(path: &Path) -> (MediaKind, &'static str) {
	let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
	match extension.as_str() {
		"jpg" | "jpeg" => (MediaKind::Image, "image/jpeg"),
		"png" => (MediaKind::Image, "image/png"),
		"webp" => (MediaKind::Image, "image/webp"),
		"gif" => (MediaKind::Gif, "image/gif"),
		"mp4" => (MediaKind::Video, "video/mp4"),
		"mov" => (MediaKind::Video, "video/quicktime"),
		"m4a" => (MediaKind::Audio, "audio/mp4"),
		"mp3" => (MediaKind::Audio, "audio/mpeg"),
		_ => (MediaKind::File, "application/octet-stream"),
	}
}
