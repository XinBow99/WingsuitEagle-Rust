//! WingsuitEagle: a desktop client for LINE. Tauri hosts the page in
//! `ui/`; the LINE session lives here, in Rust, and the page reaches it
//! through commands and events, never over the network.
//!
//! - The session file is encrypted with a passphrase
//!   ([`EncryptedFileStorage`]); the page unlocks it.
//! - Pictures, videos and stickers come through the `linemedia:` scheme.
//! - New messages raise desktop notifications; closing the window keeps
//!   the app in the tray.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod media;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use linejs_chat::{ChatService, Event, Incoming};
use linerust::{Client, Device, EncryptedFileStorage, FileState, Opened, QrLoginEvent, Storage};
use serde::Serialize;
use serde_json::{Value, json};
use tauri::async_runtime::JoinHandle;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;

use crate::media::MediaCache;

/// Messages loaded when a chat is first opened.
const HISTORY: usize = 50;
/// Largest file sent at once.
const MAX_UPLOAD: u64 = 50 * 1024 * 1024;
/// Longest text message, in characters.
const MAX_TEXT: usize = 10_000;
const TRAY_ID: &str = "main";
const APP_NAME: &str = "WingsuitEagle";

type CmdResult<T> = Result<T, String>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
	mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Everything the app knows, shared by commands, events and the media
/// scheme.
pub struct AppState {
	/// The session file.
	path: Mutex<PathBuf>,
	/// Where the chosen session file is remembered.
	settings: PathBuf,
	storage: Mutex<Option<Arc<EncryptedFileStorage>>>,
	service: RwLock<Option<Arc<ChatService>>>,
	listener: Mutex<Option<JoinHandle<()>>>,
	/// Chats whose history was fetched.
	loaded: Mutex<HashSet<String>>,
	/// Ends the QR login in progress.
	cancel_login: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
	/// The chat on screen: no notifications for it while the window has
	/// focus.
	viewing: Mutex<Option<String>>,
	notify: AtomicBool,
	told_about_tray: AtomicBool,
	media: MediaCache,
}

impl AppState {
	fn service(&self) -> CmdResult<Arc<ChatService>> {
		self.service.read().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| "尚未登入。".to_string())
	}

	fn storage(&self) -> CmdResult<Arc<EncryptedFileStorage>> {
		lock(&self.storage).clone().ok_or_else(|| "工作階段已鎖定。".to_string())
	}

	/// Forgets the session: stops listening and drops the decrypted data.
	fn close(&self) {
		if let Some(listener) = lock(&self.listener).take() {
			listener.abort();
		}
		if let Some(cancel) = lock(&self.cancel_login).take() {
			let _ = cancel.send(());
		}
		*self.service.write().unwrap_or_else(|e| e.into_inner()) = None;
		*lock(&self.storage) = None;
		lock(&self.loaded).clear();
		self.media.clear();
	}
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
	/// "missing", "plain" or "encrypted".
	file: &'static str,
	path: String,
	unlocked: bool,
	logged_in: bool,
	device: Option<String>,
}

fn file_state_name(state: FileState) -> &'static str {
	match state {
		FileState::Missing => "missing",
		FileState::Plain => "plain",
		FileState::Encrypted => "encrypted",
	}
}

#[tauri::command]
fn status(state: State<'_, AppState>) -> CmdResult<Status> {
	let path = lock(&state.path).clone();
	let file = EncryptedFileStorage::state(&path).map_err(|e| format!("讀不到 {}：{e}", path.display()))?;
	let storage = lock(&state.storage).clone();
	let device = storage.as_ref().and_then(|s| s.get_string("device").ok().flatten());
	Ok(Status {
		file: file_state_name(file),
		path: path.display().to_string(),
		unlocked: storage.is_some(),
		logged_in: state.service.read().unwrap_or_else(|e| e.into_inner()).is_some(),
		device,
	})
}

/// Uses another session file, such as the one `linejs-serve login` saved.
/// The choice is remembered.
#[tauri::command]
async fn choose_storage(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<String>> {
	if lock(&state.storage).is_some() {
		return Err("請先鎖定再換檔案。".into());
	}
	let (tx, rx) = tokio::sync::oneshot::channel();
	app.dialog().file().add_filter("工作階段檔案", &["json"]).pick_file(move |path| {
		let _ = tx.send(path);
	});
	let Some(picked) = rx.await.ok().flatten() else { return Ok(None) };
	let path = picked.into_path().map_err(|e| e.to_string())?;
	std::fs::write(&state.settings, json!({ "storagePath": path }).to_string()).map_err(|e| e.to_string())?;
	*lock(&state.path) = path.clone();
	Ok(Some(path.display().to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnlockResult {
	opened: &'static str,
	logged_in: bool,
	/// Why the saved session could not log in.
	error: Option<String>,
}

/// Opens the session file with `passphrase`. A missing file is created and
/// a plain one encrypted; then a saved session logs in.
#[tauri::command]
async fn unlock(app: AppHandle, state: State<'_, AppState>, passphrase: String) -> CmdResult<UnlockResult> {
	let existing = lock(&state.storage).clone();
	if let Some(storage) = existing {
		// Unlocked already (a second window, or a reload): check it.
		let right = tauri::async_runtime::spawn_blocking(move || storage.verify_passphrase(&passphrase))
			.await
			.unwrap_or(false);
		if !right {
			return Err("密碼不正確。".into());
		}
		let logged_in = state.service.read().unwrap_or_else(|e| e.into_inner()).is_some();
		return Ok(UnlockResult { opened: "unlocked", logged_in, error: None });
	}
	let path = lock(&state.path).clone();
	let (storage, opened) =
		tauri::async_runtime::spawn_blocking(move || EncryptedFileStorage::open(&path, &passphrase))
			.await
			.map_err(|e| e.to_string())?
			.map_err(|e| match e {
				linerust::SecureStorageError::WrongPassphrase => "密碼不正確。".to_string(),
				linerust::SecureStorageError::WeakPassphrase => "密碼至少要 8 個字元。".to_string(),
				other => other.to_string(),
			})?;
	let storage = Arc::new(storage);
	*lock(&state.storage) = Some(storage.clone());
	let opened = match opened {
		Opened::Unlocked => "unlocked",
		Opened::Created => "created",
		Opened::Migrated => "migrated",
	};
	let token = storage.get_string("authToken").map_err(|e| e.to_string())?;
	let Some(token) = token else { return Ok(UnlockResult { opened, logged_in: false, error: None }) };
	match resume(&app, storage, &token).await {
		Ok(()) => Ok(UnlockResult { opened, logged_in: true, error: None }),
		Err(e) => Ok(UnlockResult { opened, logged_in: false, error: Some(e) }),
	}
}

fn device_of(storage: &EncryptedFileStorage) -> Device {
	storage.get_string("device").ok().flatten().and_then(|d| d.parse().ok()).unwrap_or(Device::DesktopWin)
}

fn client_for(storage: Arc<EncryptedFileStorage>, device: Device) -> CmdResult<Client> {
	let client = Client::builder(device).storage(storage).build().map_err(|e| e.to_string())?;
	let saver = client.clone();
	client.on_auth_token_update(move |token| {
		if let Err(e) = saver.storage().set("authToken", token.into()) {
			eprintln!("saving the new token failed: {e}");
		}
	});
	Ok(client)
}

/// Logs in with the saved token.
async fn resume(app: &AppHandle, storage: Arc<EncryptedFileStorage>, token: &str) -> CmdResult<()> {
	let device = device_of(&storage);
	let client = client_for(storage, device)?;
	client.login_with_token(token).await.map_err(|e| {
		if e.code_name().as_deref() == Some("NOT_AUTHORIZED_DEVICE") {
			format!(
				"LINE 已結束這個登入（{}）。LINE 每種裝置類型只保留一個登入，在別處以同一類型登入會把這裡登出。請重新以 QR Code 登入，並選一個你沒在別處使用的類型。",
				device.as_str()
			)
		} else {
			e.to_string()
		}
	})?;
	start(app, client).await;
	Ok(())
}

/// Loads the chat list and starts listening for messages.
async fn start(app: &AppHandle, client: Client) {
	let state = app.state::<AppState>();
	let service = Arc::new(ChatService::new(client));
	for warning in service.load().await {
		let _ = app.emit("notice", warning);
	}
	*state.service.write().unwrap_or_else(|e| e.into_inner()) = Some(service.clone());
	update_tray(app, &service);
	let handle = app.clone();
	let listener = tauri::async_runtime::spawn(async move {
		let on_error = handle.clone();
		service
			.listen_events(
				|event| match event {
					Event::Message(incoming) => on_message(&handle, *incoming),
					Event::Read { chat_mid } => on_read(&handle, &chat_mid),
				},
				move |error| {
					let _ = on_error.emit("notice", error);
				},
			)
			.await;
	});
	if let Some(old) = lock(&state.listener).replace(listener) {
		old.abort();
	}
}

fn on_message(app: &AppHandle, incoming: Incoming) {
	let state = app.state::<AppState>();
	let Ok(service) = state.service() else { return };
	let Incoming { entry, conversation } = incoming;
	let _ = app.emit(
		"message",
		json!({
			"message": service.message_dto(&entry),
			"conversation": linejs_chat::conversation_dto(&conversation),
		}),
	);
	update_tray(app, &service);
	if entry.mine || !state.notify.load(Ordering::Relaxed) {
		return;
	}
	let focused = app.get_webview_window("main").and_then(|w| w.is_focused().ok()).unwrap_or(false);
	if focused && lock(&state.viewing).as_deref() == Some(entry.chat_mid.as_str()) {
		return;
	}
	let body = if conversation.kind == linejs_chat::Kind::Group {
		format!("{}：{}", entry.sender, entry.body)
	} else {
		entry.body.clone()
	};
	let body: String = body.chars().take(200).collect();
	if let Err(e) = app.notification().builder().title(&conversation.name).body(body).show() {
		eprintln!("notification failed: {e}");
	}
}

/// Tells the page the new read counts of our messages in a chat.
fn on_read(app: &AppHandle, chat_mid: &str) {
	let Ok(service) = app.state::<AppState>().service() else { return };
	let counts: Vec<Value> = service
		.read_counts(chat_mid)
		.into_iter()
		.map(|(reference, count)| json!({ "ref": reference, "readCount": count }))
		.collect();
	let _ = app.emit("read", json!({ "chatMid": chat_mid, "counts": counts }));
}

fn update_tray(app: &AppHandle, service: &ChatService) {
	let unread: u32 = service.conversations().iter().map(|c| c.unread).sum();
	let tooltip = if unread > 0 { format!("{APP_NAME}：{unread} 則未讀") } else { APP_NAME.to_string() };
	if let Some(tray) = app.tray_by_id(TRAY_ID) {
		let _ = tray.set_tooltip(Some(tooltip));
	}
}

/// Logs in by QR code: the page gets `login-qr` (an SVG) and `login-pin`
/// events while the phone confirms.
#[tauri::command]
async fn login_qr(app: AppHandle, state: State<'_, AppState>, device: String) -> CmdResult<()> {
	let device: Device = device.parse().map_err(|_| format!("不認得的裝置類型：{device}"))?;
	let storage = state.storage()?;
	storage.set("device", device.as_str().into()).map_err(|e| e.to_string())?;
	let client = client_for(storage, device)?;
	let (cancel, cancelled) = tokio::sync::oneshot::channel();
	if let Some(previous) = lock(&state.cancel_login).replace(cancel) {
		let _ = previous.send(());
	}
	let events = app.clone();
	let login = client.login_with_qr(move |event| match event {
		QrLoginEvent::QrCode(url) => {
			let svg = qrcode::QrCode::new(url)
				.map(|code| {
					code.render::<qrcode::render::svg::Color>()
						.min_dimensions(240, 240)
						.dark_color(qrcode::render::svg::Color("#000000"))
						.light_color(qrcode::render::svg::Color("#ffffff"))
						.build()
				})
				.unwrap_or_default();
			let _ = events.emit("login-qr", json!({ "svg": svg }));
		}
		QrLoginEvent::PinCode(pin) => {
			let _ = events.emit("login-pin", pin);
		}
	});
	let result = tokio::select! {
		result = login => result.map_err(|e| e.to_string()),
		_ = cancelled => Err("已取消登入。".to_string()),
	};
	lock(&state.cancel_login).take();
	result?;
	start(&app, client).await;
	Ok(())
}

#[tauri::command]
fn cancel_login(state: State<'_, AppState>) {
	if let Some(cancel) = lock(&state.cancel_login).take() {
		let _ = cancel.send(());
	}
}

#[tauri::command]
fn lock_session(app: AppHandle, state: State<'_, AppState>) {
	state.close();
	if let Some(tray) = app.tray_by_id(TRAY_ID) {
		let _ = tray.set_tooltip(Some(APP_NAME));
	}
}

#[tauri::command]
fn chats(state: State<'_, AppState>) -> CmdResult<Value> {
	let service = state.service()?;
	let (mid, name) = service.me();
	let conversations: Vec<Value> =
		service.conversations().iter().map(linejs_chat::conversation_dto).collect();
	let me = json!({ "mid": mid, "name": name, "picture": service.me_picture() });
	Ok(json!({ "me": me, "conversations": conversations }))
}

/// A chat's messages, fetched from LINE the first time or on `refresh`.
#[tauri::command]
async fn open_chat(state: State<'_, AppState>, mid: String, refresh: bool) -> CmdResult<Value> {
	let service = state.service()?;
	let fetch = refresh || !lock(&state.loaded).contains(&mid);
	if fetch {
		service.history(&mid, HISTORY).await.map_err(|e| e.to_string())?;
		// Read receipts are a nicety: the chat opens without them.
		if let Err(e) = service.load_reads(&mid).await {
			eprintln!("read receipts for {mid}: {e}");
		}
		lock(&state.loaded).insert(mid.clone());
	}
	let conversation = match service.conversation(&mid) {
		Some(c) => c,
		None => service.conversation_for(&mid).await,
	};
	let messages: Vec<Value> = service.messages(&mid).iter().map(|e| service.message_dto(e)).collect();
	Ok(json!({ "conversation": linejs_chat::conversation_dto(&conversation), "messages": messages }))
}

/// Which chat is on screen, if any.
#[tauri::command]
fn set_viewing(state: State<'_, AppState>, mid: Option<String>) {
	*lock(&state.viewing) = mid;
}

#[tauri::command]
fn set_notifications(state: State<'_, AppState>, enabled: bool) {
	state.notify.store(enabled, Ordering::Relaxed);
}

#[tauri::command]
async fn send_text(
	state: State<'_, AppState>,
	mid: String,
	text: String,
	reply_to: Option<String>,
) -> CmdResult<Value> {
	let text = text.trim_end();
	if text.trim().is_empty() {
		return Err("訊息是空的。".into());
	}
	if text.chars().count() > MAX_TEXT {
		return Err(format!("訊息太長（上限 {MAX_TEXT} 字）。"));
	}
	let service = state.service()?;
	let entry = service.send_text(&mid, text, reply_to.as_deref()).await.map_err(|e| e.to_string())?;
	Ok(service.message_dto(&entry))
}

async fn send_path(service: &ChatService, mid: &str, path: &Path) -> CmdResult<()> {
	let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
	let size = std::fs::metadata(path).map_err(|e| format!("{name}：{e}"))?.len();
	if size > MAX_UPLOAD {
		return Err(format!("{name} 超過 50 MiB。"));
	}
	let data = std::fs::read(path).map_err(|e| format!("{name}：{e}"))?;
	send_data(service, mid, &name, data).await
}

/// Sends content as a picture, video, audio or file message, by what it is.
async fn send_data(service: &ChatService, mid: &str, name: &str, data: Vec<u8>) -> CmdResult<()> {
	let mime = linejs_chat::sniff(&data, name, "FILE");
	service.send_file(mid, data, mime, name).await.map_err(|e| format!("{name}：{e}"))?;
	Ok(())
}

/// Decodes `encodeURIComponent` output; invalid escapes stay as they are.
fn decode_component(text: &str) -> String {
	let bytes = text.as_bytes();
	let mut out = Vec::with_capacity(bytes.len());
	let mut i = 0;
	while i < bytes.len() {
		let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
		match (bytes[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
			(b'%', Some(byte)) => {
				out.push(byte);
				i += 3;
			}
			(byte, _) => {
				out.push(byte);
				i += 1;
			}
		}
	}
	String::from_utf8_lossy(&out).into_owned()
}

/// A pasted file's name, safe to send: no folders, never empty.
fn pasted_name(header: Option<&str>) -> String {
	let name = decode_component(header.unwrap_or_default());
	let name = name.rsplit(['/', '\\']).next().unwrap_or_default().trim();
	let name: String = name.chars().filter(|c| !c.is_control()).take(120).collect();
	if name.is_empty() { "image.png".into() } else { name }
}

/// Sends pasted content. The bytes are the request body; the chat and the
/// file name (`encodeURIComponent`-encoded) come as `x-chat` and
/// `x-filename` headers.
#[tauri::command]
async fn send_pasted(state: State<'_, AppState>, request: tauri::ipc::Request<'_>) -> CmdResult<()> {
	let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok());
	let mid = header("x-chat").ok_or("沒有指定聊天。")?.to_string();
	let name = pasted_name(header("x-filename"));
	let tauri::ipc::InvokeBody::Raw(data) = request.body() else {
		return Err("沒有收到內容。".into());
	};
	if data.is_empty() {
		return Err("貼上的內容是空的。".into());
	}
	if data.len() as u64 > MAX_UPLOAD {
		return Err(format!("{name} 超過 50 MiB。"));
	}
	let service = state.service()?;
	send_data(&service, &mid, &name, data.clone()).await
}

/// Sends files: the ones dropped on the window, or picked in a dialog.
/// Returns how many were sent.
#[tauri::command]
async fn send_files(
	app: AppHandle,
	state: State<'_, AppState>,
	mid: String,
	paths: Option<Vec<PathBuf>>,
) -> CmdResult<usize> {
	let service = state.service()?;
	let paths = match paths {
		Some(paths) => paths,
		None => {
			let (tx, rx) = tokio::sync::oneshot::channel();
			app.dialog().file().pick_files(move |paths| {
				let _ = tx.send(paths);
			});
			let picked = rx.await.ok().flatten().unwrap_or_default();
			picked.into_iter().filter_map(|p| p.into_path().ok()).collect()
		}
	};
	for path in &paths {
		send_path(&service, &mid, path).await?;
	}
	Ok(paths.len())
}

#[tauri::command]
async fn react(state: State<'_, AppState>, reference: u64, reaction: String) -> CmdResult<()> {
	let service = state.service()?;
	let entry = service.entry(reference).ok_or("找不到這則訊息。")?;
	let reaction = linejs_chat::reaction(&reaction).ok_or("不認得的回應。")?;
	service.react(&entry, reaction).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn unsend(state: State<'_, AppState>, reference: u64) -> CmdResult<()> {
	let service = state.service()?;
	let entry = service.entry(reference).ok_or("找不到這則訊息。")?;
	if !entry.mine {
		return Err("只能收回自己的訊息。".into());
	}
	service.unsend(&entry).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mark_read(state: State<'_, AppState>, app: AppHandle, mid: String) -> CmdResult<()> {
	let service = state.service()?;
	service.mark_read(&mid).await.map_err(|e| e.to_string())?;
	update_tray(&app, &service);
	Ok(())
}

/// Saves a media message to a file the user picks.
#[tauri::command]
async fn save_media(app: AppHandle, state: State<'_, AppState>, reference: u64) -> CmdResult<bool> {
	let service = state.service()?;
	let entry = service.entry(reference).ok_or("找不到這則訊息。")?;
	let (data, mime) = state.media.message(&service, &entry).await?;
	let name = entry
		.message
		.content_metadata
		.as_ref()
		.and_then(|m| m.get("FILE_NAME"))
		.map(|n| n.replace(['/', '\\'], "_"))
		.unwrap_or_else(|| {
			format!("line-{}.{}", entry.id.as_deref().unwrap_or("media"), linejs_chat::extension(&mime))
		});
	let (tx, rx) = tokio::sync::oneshot::channel();
	app.dialog().file().set_file_name(&name).save_file(move |path| {
		let _ = tx.send(path);
	});
	let Some(path) = rx.await.ok().flatten() else { return Ok(false) };
	let path = path.into_path().map_err(|e| e.to_string())?;
	std::fs::write(&path, data.as_slice()).map_err(|e| e.to_string())?;
	Ok(true)
}

/// Opens a link from a message in the browser.
#[tauri::command]
fn open_url(app: AppHandle, url: String) -> CmdResult<()> {
	if !(url.starts_with("https://") || url.starts_with("http://")) {
		return Err("只能開啟 http 和 https 連結。".into());
	}
	app.opener().open_url(url, None::<&str>).map_err(|e| e.to_string())
}

fn show_window(app: &AppHandle) {
	if let Some(window) = app.get_webview_window("main") {
		let _ = window.show();
		let _ = window.unminimize();
		let _ = window.set_focus();
	}
}

/// The session file: `$LINEJS_STORAGE`, else the one chosen before, else
/// `storage.json` in the app's data folder.
fn storage_path(app: &AppHandle, settings: &Path) -> PathBuf {
	if let Some(path) = std::env::var_os("LINEJS_STORAGE") {
		return path.into();
	}
	let chosen = std::fs::read_to_string(settings)
		.ok()
		.and_then(|text| serde_json::from_str::<Value>(&text).ok())
		.and_then(|v| v.get("storagePath").and_then(Value::as_str).map(PathBuf::from));
	chosen.unwrap_or_else(|| {
		app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from(".")).join("storage.json")
	})
}

fn main() {
	tauri::Builder::default()
		.plugin(tauri_plugin_notification::init())
		.plugin(tauri_plugin_dialog::init())
		.plugin(tauri_plugin_opener::init())
		.setup(|app| {
			let handle = app.handle();
			for dir in [app.path().app_data_dir()?, app.path().app_config_dir()?] {
				std::fs::create_dir_all(dir)?;
			}
			let settings = app.path().app_config_dir()?.join("settings.json");
			app.manage(AppState {
				path: Mutex::new(storage_path(handle, &settings)),
				settings,
				storage: Mutex::default(),
				service: RwLock::default(),
				listener: Mutex::default(),
				loaded: Mutex::default(),
				cancel_login: Mutex::default(),
				viewing: Mutex::default(),
				notify: AtomicBool::new(true),
				told_about_tray: AtomicBool::new(false),
				media: MediaCache::default(),
			});

			let show = MenuItem::with_id(app, "show", "顯示視窗", true, None::<&str>)?;
			let quit = MenuItem::with_id(app, "quit", "結束", true, None::<&str>)?;
			let menu = Menu::with_items(app, &[&show, &quit])?;
			let mut tray = TrayIconBuilder::with_id(TRAY_ID)
				.tooltip(APP_NAME)
				.menu(&menu)
				.show_menu_on_left_click(false)
				.on_menu_event(|app, event| match event.id.as_ref() {
					"show" => show_window(app),
					"quit" => app.exit(0),
					_ => {}
				})
				.on_tray_icon_event(|tray, event| {
					if let TrayIconEvent::Click {
						button: MouseButton::Left,
						button_state: MouseButtonState::Up,
						..
					} = event
					{
						show_window(tray.app_handle());
					}
				});
			if let Some(icon) = app.default_window_icon() {
				tray = tray.icon(icon.clone());
			}
			tray.build(app)?;
			Ok(())
		})
		.on_window_event(|window, event| {
			// Closing keeps the app in the tray, so messages still notify.
			if let WindowEvent::CloseRequested { api, .. } = event {
				api.prevent_close();
				let _ = window.hide();
				let state = window.state::<AppState>();
				if !state.told_about_tray.swap(true, Ordering::Relaxed) {
					let _ = window
						.notification()
						.builder()
						.title(APP_NAME)
						.body("仍在系統匣執行，有新訊息會通知你。要結束請在系統匣圖示上按右鍵。")
						.show();
				}
			}
		})
		.register_asynchronous_uri_scheme_protocol("linemedia", |ctx, request, responder| {
			let app = ctx.app_handle().clone();
			tauri::async_runtime::spawn(async move {
				responder.respond(media::respond(&app, request.uri()).await);
			});
		})
		.invoke_handler(tauri::generate_handler![
			status,
			choose_storage,
			unlock,
			login_qr,
			cancel_login,
			lock_session,
			chats,
			open_chat,
			set_viewing,
			set_notifications,
			send_text,
			send_files,
			send_pasted,
			react,
			unsend,
			mark_read,
			save_media,
			open_url,
		])
		.run(tauri::generate_context!())
		.expect("the app failed to start");
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn names_pasted_files() {
		assert_eq!(pasted_name(Some("%E6%88%AA%E5%9C%96.png")), "截圖.png");
		assert_eq!(pasted_name(Some("..%2F..%2Fevil.exe")), "evil.exe");
		assert_eq!(pasted_name(Some("a%5Cb.jpg")), "b.jpg");
		assert_eq!(pasted_name(Some("")), "image.png");
		assert_eq!(pasted_name(None), "image.png");
		assert_eq!(pasted_name(Some("100%.png")), "100%.png");
		assert_eq!(decode_component("a%2"), "a%2");
	}
}
