//! Shared by the examples: the session `qr_login` saves, and file kinds.
#![allow(dead_code)]

use std::path::Path;

use linejs::{Client, Device, FileStorage, MediaKind, Storage};

/// Logs in with the session in `storage.json`, as `qr_login` saved it, and
/// keeps saving rotated tokens there.
pub async fn open_session() -> linejs::Result<Client> {
	let storage = FileStorage::new("storage.json")?;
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
	let c = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = c.storage().set("authToken", token.into()) {
			eprintln!("saving token: {e}");
		}
	});
	client.login_with_token(&token).await?;
	Ok(client)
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
