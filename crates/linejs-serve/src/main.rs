//! `linejs-serve`: a web client for LINE. The backend keeps the LINE
//! session, loads chats, listens for messages, and exposes them to the
//! linejs web frontend (served from this binary) as a JSON API with a
//! Server-Sent Events stream.

mod assets;
mod channel;
mod web;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Parser, Subcommand, ValueEnum};
use linerust::{Client, Device, EncryptedFileStorage, FileState, QrLoginEvent, SecureStorageError, Storage};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use rand::RngCore;

use crate::web::{Options, UnlockError, Unlocker, WebServer};
use linejs_chat::ChatService;

const PASSPHRASE_ENV: &str = "LINEJS_PROFILE_PASSPHRASE";

#[derive(Parser)]
#[command(
	name = "linejs-serve",
	version,
	about = "Chat on LINE in the browser: a Rust backend for the linejs web client."
)]
struct Cli {
	#[command(subcommand)]
	command: Option<Command>,
	/// The session file `linejs-serve login` saved, encrypted with a
	/// passphrase. A plain one from an older version is encrypted on first
	/// use.
	#[arg(long, global = true, default_value = "storage.json")]
	storage: PathBuf,
	/// Address to listen on. Anyone who can reach it and knows the token can
	/// read and send your messages.
	#[arg(long, default_value = "127.0.0.1")]
	host: String,
	/// Port to listen on (0 picks a free one).
	#[arg(long, default_value_t = 8787)]
	port: u16,
	/// Sign-in token for the browser, at least 12 characters (default: a
	/// random one, printed in the URL).
	#[arg(long, env = "LINEJS_WEB_TOKEN", hide_env_values = true)]
	token: Option<String>,
	/// Messages loaded when a chat is first opened (1 to 200).
	#[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=200))]
	history: u16,
	/// Send the API and events without the page's own encryption.
	#[arg(long)]
	no_app_encryption: bool,
	/// How the session file is unlocked: in the browser at every sign-in
	/// (default), or once at startup (from $LINEJS_PROFILE_PASSPHRASE or a
	/// prompt).
	#[arg(long, value_enum)]
	unlock: Option<UnlockMode>,
	/// Largest accepted upload in MiB.
	#[arg(long, default_value_t = 50)]
	max_upload_mib: usize,
}

#[derive(Subcommand)]
enum Command {
	/// Log in by QR code and save the session.
	Login {
		/// Device type to log in as. LINE keeps one session per type, so pick
		/// one you do not use elsewhere (DESKTOPWIN logs out LINE for Windows).
		#[arg(long, env = "LINE_DEVICE", default_value = "DESKTOPMAC")]
		device: String,
	},
	/// Encrypt a plain session file with a passphrase.
	Encrypt,
	/// Protect the session file with a new passphrase.
	ChangePassphrase,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum UnlockMode {
	Browser,
	Startup,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() {
	let cli = Cli::parse();
	let result = match cli.command {
		Some(Command::Login { ref device }) => login(&cli.storage, device).await,
		Some(Command::Encrypt) => encrypt(&cli.storage).await,
		Some(Command::ChangePassphrase) => change_passphrase(&cli.storage).await,
		None => serve(cli).await,
	};
	if let Err(e) = result {
		eprintln!("error: {e}");
		std::process::exit(1);
	}
}

fn passphrase(prompt: &str) -> Result<String, BoxError> {
	if let Ok(passphrase) = std::env::var(PASSPHRASE_ENV) {
		return Ok(passphrase);
	}
	Ok(rpassword::prompt_password(prompt)?)
}

/// A new passphrase, asked twice (or taken from the environment).
fn new_passphrase(prompt: &str) -> Result<String, BoxError> {
	if let Ok(passphrase) = std::env::var(PASSPHRASE_ENV) {
		return Ok(passphrase);
	}
	let first = rpassword::prompt_password(prompt)?;
	linerust::secure_storage::check_passphrase(&first)?;
	if rpassword::prompt_password("Repeat it: ")? != first {
		return Err("the passphrases do not match".into());
	}
	Ok(first)
}

/// Opens the session file off the async threads: scrypt takes a moment.
async fn open_storage(path: &Path, passphrase: String) -> Result<EncryptedFileStorage, SecureStorageError> {
	let path = path.to_path_buf();
	tokio::task::spawn_blocking(move || EncryptedFileStorage::open(&path, &passphrase))
		.await
		.expect("opening the session file does not panic")
		.map(|(storage, _)| storage)
}

fn missing(path: &Path) -> BoxError {
	format!("no session in {}: run `linejs-serve login` first", path.display()).into()
}

/// Logs in by QR code into the session file: it is created, encrypted or
/// unlocked first.
async fn login(path: &Path, device: &str) -> Result<(), BoxError> {
	let device: Device =
		device.parse().map_err(|e: linerust::UnknownDevice| format!("unknown device type {}", e.0))?;
	let storage = match EncryptedFileStorage::state(path)? {
		FileState::Plain => migrate(path).await?,
		FileState::Encrypted => open_storage(path, passphrase("Passphrase for the session file: ")?).await?,
		FileState::Missing => {
			let passphrase = new_passphrase("Passphrase to encrypt the session file (8+ characters): ")?;
			let path = path.to_path_buf();
			let (storage, opened) =
				tokio::task::spawn_blocking(move || EncryptedFileStorage::open(&path, &passphrase)).await??;
			debug_assert_eq!(opened, linerust::Opened::Created);
			storage
		}
	};
	// The token works only with this device type; serving reads it back.
	storage.set("device", device.as_str().into())?;
	let client = Client::builder(device).storage(storage).build()?;
	let saver = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = saver.storage().set("authToken", token.into()) {
			eprintln!("saving the new token failed: {e}");
		}
	});
	let profile = client
		.login_with_qr(|event| match event {
			QrLoginEvent::QrCode(url) => {
				match QrCode::new(url) {
					Ok(code) => println!("{}", code.render::<Dense1x2>().quiet_zone(true).build()),
					Err(e) => eprintln!("cannot draw the QR code ({e}); open the URL instead"),
				}
				println!("Scan with the LINE app (logging in as {}): {url}", device.as_str());
			}
			QrLoginEvent::PinCode(pin) => println!("Enter this PIN on your phone: {pin}"),
		})
		.await?;
	println!(
		"Logged in as {}. Start the web client with linejs-serve.",
		profile.display_name.unwrap_or_default()
	);
	Ok(())
}

/// Encrypts a plain session file in place.
async fn migrate(path: &Path) -> Result<EncryptedFileStorage, BoxError> {
	println!("{} holds your LINE session in the clear: choose a passphrase to encrypt it.", path.display());
	let storage = open_storage(path, new_passphrase("New passphrase (8+ characters): ")?).await?;
	println!("Encrypted {}. Keep the passphrase: it cannot be recovered.", path.display());
	Ok(storage)
}

async fn encrypt(path: &Path) -> Result<(), BoxError> {
	match EncryptedFileStorage::state(path)? {
		FileState::Missing => Err(missing(path)),
		FileState::Encrypted => Err(format!("{} is encrypted already", path.display()).into()),
		FileState::Plain => migrate(path).await.map(drop),
	}
}

async fn change_passphrase(path: &Path) -> Result<(), BoxError> {
	match EncryptedFileStorage::state(path)? {
		FileState::Missing => return Err(missing(path)),
		FileState::Plain => {
			return Err(format!("{} is not encrypted: run `linejs-serve encrypt`", path.display()).into());
		}
		FileState::Encrypted => {}
	}
	let storage = open_storage(path, passphrase("Current passphrase: ")?).await?;
	let new = new_passphrase("New passphrase (8+ characters): ")?;
	tokio::task::spawn_blocking(move || storage.change_passphrase(&new)).await??;
	println!("Changed the passphrase of {}.", path.display());
	Ok(())
}

/// Logs in with the session in `storage` and loads the chat list.
async fn open_service(storage: impl Storage + 'static) -> Result<Arc<ChatService>, BoxError> {
	let token =
		storage.get_string("authToken")?.ok_or("the session file holds no authToken: log in again")?;
	// The token works only with the device type it was issued to.
	let device = storage.get_string("device")?.and_then(|d| d.parse().ok()).unwrap_or(Device::DesktopWin);
	let client = Client::builder(device).storage(storage).build()?;
	let saver = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = saver.storage().set("authToken", token.into()) {
			eprintln!("saving the new token failed: {e}");
		}
	});
	let profile = client.login_with_token(&token).await.map_err(|e| -> BoxError {
		if e.code_name().as_deref() != Some("NOT_AUTHORIZED_DEVICE") {
			return e.into();
		}
		format!(
			"{e}\nLINE ended this session: it allows one login per device type, so signing in as {} elsewhere \
			 (such as the LINE app for that platform) logs this one out. Log in again with a device type you \
			 use nowhere else, for example:\n  linejs-serve login --device DESKTOPMAC",
			device.as_str()
		)
		.into()
	})?;
	let service = Arc::new(ChatService::new(client));
	for warning in service.load().await {
		eprintln!("warning: {warning}");
	}
	eprintln!(
		"Logged in as {} with {} chats.",
		profile.display_name.as_deref().unwrap_or("?"),
		service.conversations().len()
	);
	Ok(service)
}

/// The session once a browser unlocked it, with the storage that checks
/// later passphrases.
type Opened = Option<(Arc<EncryptedFileStorage>, Arc<ChatService>)>;

/// Unlocks in the browser: the first right passphrase opens the session,
/// later ones are checked against the file's key.
fn browser_unlocker(path: PathBuf) -> Unlocker {
	let opened: Arc<tokio::sync::Mutex<Opened>> = Arc::default();
	Arc::new(move |passphrase: String| {
		let opened = opened.clone();
		let path = path.clone();
		Box::pin(async move {
			let mut opened = opened.lock().await;
			if let Some((storage, service)) = &*opened {
				let storage = storage.clone();
				let right = tokio::task::spawn_blocking(move || storage.verify_passphrase(&passphrase))
					.await
					.unwrap_or(false);
				return if right { Ok(service.clone()) } else { Err(UnlockError::WrongPassphrase) };
			}
			let storage = open_storage(&path, passphrase).await.map_err(|e| match e {
				SecureStorageError::WrongPassphrase => UnlockError::WrongPassphrase,
				other => UnlockError::Failed(other.to_string()),
			})?;
			let storage = Arc::new(storage);
			let service =
				open_service(storage.clone()).await.map_err(|e| UnlockError::Failed(e.to_string()))?;
			*opened = Some((storage, service.clone()));
			Ok(service)
		})
	})
}

async fn serve(cli: Cli) -> Result<(), BoxError> {
	let token = match cli.token.filter(|t| !t.is_empty()) {
		Some(token) if token.chars().count() < 12 => {
			return Err("the web token must be at least 12 characters long".into());
		}
		Some(token) => (token, false),
		None => {
			let mut bytes = [0u8; 24];
			rand::rngs::OsRng.fill_bytes(&mut bytes);
			(URL_SAFE_NO_PAD.encode(bytes), true)
		}
	};
	let app_encryption = !cli.no_app_encryption;
	let mut mode = cli.unlock.unwrap_or(UnlockMode::Browser);
	if mode == UnlockMode::Browser && !app_encryption {
		return Err("unlocking in the browser needs the page's encryption: drop --no-app-encryption, or pass --unlock startup".into());
	}

	let (service, unlock) = match EncryptedFileStorage::state(&cli.storage)? {
		FileState::Missing => return Err(missing(&cli.storage)),
		// The passphrase was just typed here: no need to ask again in the
		// browser this time.
		FileState::Plain => {
			mode = UnlockMode::Startup;
			(Some(open_service(migrate(&cli.storage).await?).await?), None)
		}
		FileState::Encrypted if mode == UnlockMode::Startup => {
			let storage =
				open_storage(&cli.storage, passphrase("Passphrase for the session file: ")?).await?;
			(Some(open_service(storage).await?), None)
		}
		FileState::Encrypted => (None, Some(browser_unlocker(cli.storage.clone()))),
	};

	let server = WebServer::new(
		Options {
			token: token.0.clone(),
			history_size: usize::from(cli.history),
			app_encryption,
			max_upload: cli.max_upload_mib * 1024 * 1024,
			heartbeat: Duration::from_secs(25),
			version: env!("CARGO_PKG_VERSION").into(),
			unlock,
			listen: true,
		},
		service,
	);
	server.start();

	let listener = tokio::net::TcpListener::bind((cli.host.as_str(), cli.port)).await?;
	let address = listener.local_addr()?;
	let loopback = address.ip().is_loopback();
	let shown = if address.ip().is_unspecified() { "127.0.0.1".to_string() } else { cli.host.clone() };
	let url = format!("http://{shown}:{}/", address.port());
	match token {
		(token, true) => println!("Open {url}#token={token}"),
		(_, false) => println!("Open {url} and sign in with your token"),
	}
	if mode == UnlockMode::Browser {
		println!("The browser asks for the session file's passphrase at sign-in.");
	}
	if !loopback {
		eprintln!(
			"warning: listening beyond this computer over plain HTTP. Browsers only allow the page's encryption on localhost or HTTPS; put an HTTPS proxy in front."
		);
	}
	axum::serve(listener, server.router())
		.with_graceful_shutdown(async {
			let _ = tokio::signal::ctrl_c().await;
		})
		.await?;
	Ok(())
}
