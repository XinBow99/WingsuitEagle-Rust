//! Sends a file as an E2EE image, GIF, video, audio or file message.
//!
//! ```sh
//! cargo run -p linejs --example send_file -- <mid> <path>
//! ```
//!
//! `<mid>` is a user (`u...`) or group (`c...`); the `chat` example lists
//! them. The kind of message follows the file extension. The session and
//! E2EE keys come from `storage.json`, as `qr_login` saves them.

mod shared;

use std::path::Path;

use linejs::UploadMedia;

#[tokio::main]
async fn main() -> linejs::Result<()> {
	let mut args = std::env::args().skip(1);
	let (Some(to), Some(path)) = (args.next(), args.next()) else {
		eprintln!("usage: send_file <mid> <path>");
		std::process::exit(2);
	};
	let path = Path::new(&path);
	let data = std::fs::read(path)?;
	let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
	let (kind, mime) = shared::media_kind(path);

	let client = shared::open_session().await?;
	let upload = UploadMedia::new(to, kind, data).file_name(file_name).mime_type(mime);
	let message = client.obs().send_media(upload).await?;
	println!("sent {kind:?} as message {}", message.id.as_deref().unwrap_or("?"));
	Ok(())
}
