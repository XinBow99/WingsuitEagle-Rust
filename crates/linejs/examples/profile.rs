//! Logs in with a token and prints the profile and chat list.
//!
//! ```sh
//! LINE_AUTH_TOKEN=... cargo run -p linejs --example profile
//! ```

use linejs::{Client, Device};

#[tokio::main]
async fn main() -> linejs::Result<()> {
	let token = std::env::var("LINE_AUTH_TOKEN").expect("set LINE_AUTH_TOKEN");
	let device = std::env::var("LINE_DEVICE")
		.ok()
		.map(|d| d.parse().expect("unknown LINE_DEVICE"))
		.unwrap_or(Device::DesktopWin);

	let client = Client::new(device)?;
	let profile = client.login_with_token(&token).await?;
	println!("{}", serde_json::to_string_pretty(&profile)?);

	let chats = client.talk().get_all_chat_mids(true, false).await?;
	let mids = chats.member_chat_mids.unwrap_or_default();
	println!("{} chats", mids.len());
	if !mids.is_empty() {
		let first: Vec<&str> = mids.iter().take(10).map(String::as_str).collect();
		for chat in client.talk().get_chats(&first, false, false).await?.chats.unwrap_or_default() {
			println!("  {} {}", chat.chat_mid.unwrap_or_default(), chat.chat_name.unwrap_or_default());
		}
	}
	Ok(())
}
