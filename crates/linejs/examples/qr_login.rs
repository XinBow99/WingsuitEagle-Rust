//! Logs in by QR code, shown in the terminal, and saves the session.
//!
//! ```sh
//! cargo run -p linejs --example qr_login
//! LINE_DEVICE=IOSIPAD cargo run -p linejs --example qr_login
//! ```
//!
//! Scan the code with the LINE app's QR code reader. On the first login the
//! phone also asks for the PIN printed here. The token, refresh token, QR
//! certificate and E2EE keys go to `storage.json`; `echo_bot` picks the
//! session up from there.

use linejs::{Client, Device, FileStorage, QrLoginEvent, Storage};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

#[tokio::main]
async fn main() -> linejs::Result<()> {
	let storage = FileStorage::new("storage.json")?;
	// LINE keeps one session per device type: logging in as DESKTOPWIN logs
	// out LINE for Windows, and the other way round. LINE_DEVICE picks
	// another, such as IOSIPAD or DESKTOPMAC.
	let device: Device = match std::env::var("LINE_DEVICE") {
		Ok(name) => name.parse().map_err(|e: linejs::UnknownDevice| {
			linejs::Error::InvalidArgument(format!("unknown LINE_DEVICE {}", e.0))
		})?,
		Err(_) => Device::DesktopWin,
	};
	// The token works only with this device type; echo_bot reads it back.
	storage.set("device", device.as_str().into())?;
	let client = Client::builder(device).storage(storage).build()?;
	let c = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = c.storage().set("authToken", token.into()) {
			eprintln!("saving token: {e}");
		}
	});

	let profile = client
		.login_with_qr(|event| match event {
			QrLoginEvent::QrCode(url) => {
				match QrCode::new(url) {
					Ok(code) => println!("{}", code.render::<Dense1x2>().quiet_zone(true).build()),
					Err(e) => eprintln!("cannot draw the QR code ({e}); open the URL instead"),
				}
				println!("Scan with the LINE app: {url}");
			}
			QrLoginEvent::PinCode(pin) => println!("Enter this PIN on your phone: {pin}"),
		})
		.await?;
	println!(
		"Logged in as {} ({})",
		profile.display_name.unwrap_or_default(),
		profile.mid.unwrap_or_default()
	);
	Ok(())
}
