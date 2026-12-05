//! The backend of the web client, as WingsuitEagle's `web-server.ts`: it
//! owns the LINE session (through [`ChatService`]) and exposes it as a
//! small JSON API plus a Server-Sent Events stream. The browser frontend
//! only renders what this returns.
//!
//! By default every API call and event is sealed inside the page's own
//! encrypted channel ([`crate::channel`]); the plain JSON API is then only
//! for `Authorization: Bearer` clients, and only with app encryption off,
//! since this server does not speak HTTPS itself.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngCore;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::ReceiverStream;

use crate::assets::{self, Asset};
use crate::channel::{self, Key, ReplayGuard, aad};
use crate::service::{self, ChatService, Conversation, Entry, Incoming, ServiceError};

const JSON_LIMIT: usize = 64 * 1024;
const TEXT_LIMIT: usize = 10_000;
const QUOTE_LIMIT: usize = 140;
const MAX_SESSIONS: usize = 64;
const MAX_PENDING_HANDSHAKES: usize = 32;
const HANDSHAKE_TTL: Duration = Duration::from_secs(60);
/// Wrong passphrases allowed per window, across all sessions.
const UNLOCK_FAILURES: usize = 5;
const UNLOCK_WINDOW: Duration = Duration::from_secs(5 * 60);
const PASSPHRASE_LIMIT: usize = 1024;
const STICKER_CACHE_SIZE: usize = 300;
const STICKER_BYTES_LIMIT: usize = 2 * 1024 * 1024;
const COOKIE: &str = "linejs_session";
/// Media types a browser may render inline; anything else is a download.
const INLINE_MEDIA: [&str; 14] = [
	"image/jpeg",
	"image/png",
	"image/gif",
	"image/webp",
	"video/mp4",
	"video/webm",
	"video/quicktime",
	"audio/mpeg",
	"audio/mp4",
	"audio/aac",
	"audio/ogg",
	"audio/wav",
	"audio/webm",
	"audio/x-m4a",
];
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' blob:; media-src 'self' blob:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
/// Headers an encrypted request may carry into the API.
const INNER_HEADERS: [&str; 2] = ["content-type", "x-filename"];

/// Why unlocking the session file failed.
#[derive(Debug)]
pub enum UnlockError {
	WrongPassphrase,
	Failed(String),
}

pub type UnlockFuture = Pin<Box<dyn Future<Output = Result<Arc<ChatService>, UnlockError>> + Send>>;
/// Opens the LINE session with a passphrase the first time; checks the
/// passphrase against it later.
pub type Unlocker = Arc<dyn Fn(String) -> UnlockFuture + Send + Sync>;

pub struct Options {
	/// Shared secret the browser proves it knows to start a session.
	pub token: String,
	/// Messages loaded when a chat is first opened.
	pub history_size: usize,
	/// Seal every API call and event inside the page (default).
	pub app_encryption: bool,
	pub max_upload: usize,
	/// Interval between SSE keep-alive comments.
	pub heartbeat: Duration,
	pub version: String,
	/// Unlock the session file in the browser: every browser session must
	/// send the passphrase through the encrypted channel.
	pub unlock: Option<Unlocker>,
	/// Relay LINE messages to the browsers (tests turn it off).
	pub listen: bool,
}

#[derive(Debug)]
pub struct HttpError {
	status: u16,
	message: String,
}

impl HttpError {
	fn new(status: u16, message: impl Into<String>) -> Self {
		Self { status, message: message.into() }
	}
}

impl From<ServiceError> for HttpError {
	fn from(e: ServiceError) -> Self {
		Self::new(e.status, e.message)
	}
}

impl From<channel::ChannelError> for HttpError {
	fn from(e: channel::ChannelError) -> Self {
		Self::new(400, e.0)
	}
}

type HttpResult<T> = Result<T, HttpError>;

/// A request as the API routes see it, whichever transport carried it.
struct ApiRequest {
	method: Method,
	path: String,
	query: String,
	headers: HashMap<String, String>,
	body: Bytes,
}

impl ApiRequest {
	fn has_query(&self, name: &str) -> bool {
		self.query.split('&').any(|pair| pair.split('=').next() == Some(name))
	}

	fn header(&self, name: &str) -> Option<&str> {
		self.headers.get(name).map(String::as_str)
	}

	fn json(&self) -> HttpResult<Map<String, Value>> {
		// Requiring JSON also forces a CORS preflight for any cross-origin caller.
		if !self.header("content-type").is_some_and(|t| t.starts_with("application/json")) {
			return Err(HttpError::new(415, "Expected application/json."));
		}
		if self.body.len() > JSON_LIMIT {
			return Err(HttpError::new(413, "Request body is too large."));
		}
		let body = if self.body.is_empty() { &b"{}"[..] } else { &self.body[..] };
		match serde_json::from_slice(body) {
			Ok(Value::Object(map)) => Ok(map),
			_ => Err(HttpError::new(400, "Expected a JSON object.")),
		}
	}
}

/// What a route answers; the transport turns it into bytes on the wire.
#[derive(Default)]
struct ApiResult {
	status: u16,
	json: Option<Value>,
	bytes: Option<Vec<u8>>,
	headers: Vec<(&'static str, String)>,
}

impl ApiResult {
	fn status(status: u16) -> Self {
		Self { status, ..Default::default() }
	}
	fn json(status: u16, json: Value) -> Self {
		Self { status, json: Some(json), ..Default::default() }
	}
	fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
		self.headers.push((name, value.into()));
		self
	}
}

struct Session {
	/// Present for browser sessions made through the encrypted handshake.
	key: Option<Key>,
	/// False until this session sent the passphrase (unlock mode only).
	unlocked: bool,
	replay: ReplayGuard,
	last_used: Instant,
}

struct EventStream {
	tx: mpsc::Sender<Bytes>,
	/// Encrypted streams number their events: the browser rejects repeats.
	key: Option<Key>,
	sent: u64,
}

pub struct WebServer {
	options: Options,
	assets: HashMap<&'static str, Asset>,
	service: RwLock<Option<Arc<ChatService>>>,
	sessions: Mutex<HashMap<String, Session>>,
	handshakes: Mutex<HashMap<String, (Key, Instant)>>,
	streams: Mutex<Vec<EventStream>>,
	failed_logins: Mutex<Vec<Instant>>,
	failed_unlocks: Mutex<Vec<Instant>>,
	loaded: Mutex<HashSet<String>>,
	loading: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
	/// Sticker images by URL, oldest first.
	stickers: Mutex<Vec<(String, Arc<Vec<u8>>)>>,
	http: reqwest::Client,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
	m.lock().unwrap_or_else(|e| e.into_inner())
}

fn digest(value: &str) -> [u8; 32] {
	Sha256::digest(value).into()
}

fn safe_equal(a: &str, b: &str) -> bool {
	bool::from(digest(a).ct_eq(&digest(b)))
}

fn random_id(bytes: usize) -> String {
	let mut buf = vec![0u8; bytes];
	rand::rngs::OsRng.fill_bytes(&mut buf);
	URL_SAFE_NO_PAD.encode(buf)
}

fn is_mid(mid: &str) -> bool {
	let mut chars = mid.chars();
	chars.next().is_some_and(|c| c.is_ascii_lowercase())
		&& (2..=81).contains(&mid.len())
		&& chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `decodeURIComponent`: `None` for malformed escapes or bytes that are
/// not UTF-8.
fn decode_uri_component(raw: &str) -> Option<String> {
	let bytes = raw.as_bytes();
	let mut out = Vec::with_capacity(bytes.len());
	let mut i = 0;
	while i < bytes.len() {
		if bytes[i] == b'%' {
			let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
			out.push(u8::from_str_radix(hex, 16).ok()?);
			i += 3;
		} else {
			out.push(bytes[i]);
			i += 1;
		}
	}
	String::from_utf8(out).ok()
}

fn clean_filename(raw: Option<&str>) -> String {
	let name = raw.map(|r| decode_uri_component(r).unwrap_or_else(|| r.to_string())).unwrap_or_default();
	let name: String = name.chars().filter(|c| !matches!(*c as u32, 0..=0x1f | 0x7f)).collect();
	let name = name.rsplit(['/', '\\']).next().unwrap_or_default().trim();
	let name: String = name.chars().take(200).collect();
	if name.is_empty() { "file".into() } else { name }
}

fn cookie(headers: &HeaderMap) -> Option<String> {
	headers
		.get_all(header::COOKIE)
		.iter()
		.filter_map(|v| v.to_str().ok())
		.flat_map(|v| v.split(';'))
		.find_map(|part| {
			let (name, value) = part.split_once('=')?;
			(name.trim() == COOKIE).then(|| value.trim().to_string())
		})
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
	headers.get(name).and_then(|v| v.to_str().ok())
}

pub fn conversation_dto(c: &Conversation) -> Value {
	serde_json::to_value(c).expect("conversations serialize")
}

impl WebServer {
	pub fn new(options: Options, service: Option<Arc<ChatService>>) -> Arc<Self> {
		assert!(
			service.is_some() || options.unlock.is_some(),
			"the web server needs a service or an unlocker"
		);
		assert!(
			options.unlock.is_none() || options.app_encryption,
			"unlocking in the browser needs app encryption"
		);
		Arc::new(Self {
			options,
			assets: assets::load(),
			service: RwLock::new(service),
			sessions: Mutex::default(),
			handshakes: Mutex::default(),
			streams: Mutex::default(),
			failed_logins: Mutex::default(),
			failed_unlocks: Mutex::default(),
			loaded: Mutex::default(),
			loading: Mutex::default(),
			stickers: Mutex::default(),
			http: reqwest::Client::new(),
		})
	}

	pub fn router(self: &Arc<Self>) -> Router {
		Router::new().fallback(handle).with_state(self.clone())
	}

	/// Starts the keep-alive comments and, when the service is open
	/// already, relaying LINE messages.
	pub fn start(self: &Arc<Self>) {
		let server = Arc::downgrade(self);
		let every = self.options.heartbeat;
		tokio::spawn(async move {
			let mut interval = tokio::time::interval(every);
			interval.tick().await;
			loop {
				interval.tick().await;
				let Some(server) = server.upgrade() else { return };
				lock(&server.streams).retain(|s| s.tx.try_send(Bytes::from_static(b": ping\n\n")).is_ok());
			}
		});
		if let Some(service) = self.current() {
			self.attach(service);
		}
	}

	fn current(&self) -> Option<Arc<ChatService>> {
		self.service.read().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// The LINE session; routes only run for unlocked sessions.
	fn svc(&self) -> HttpResult<Arc<ChatService>> {
		self.current().ok_or_else(|| HttpError::new(423, "Enter the profile passphrase."))
	}

	fn attach(self: &Arc<Self>, service: Arc<ChatService>) {
		if !self.options.listen {
			return;
		}
		let server = self.clone();
		tokio::spawn(async move {
			let on_message = |incoming: Incoming| {
				let message = server.message_dto(&incoming.entry, &service);
				let conversation = conversation_dto(&incoming.conversation);
				server.broadcast(
					"message",
					json!({ "message": message, "conversation": conversation, "edited": false }),
				);
			};
			let on_error =
				|text: String| server.broadcast("notice", json!({ "level": "error", "text": text }));
			service.listen(on_message, on_error).await;
		});
	}

	fn broadcast(&self, kind: &str, data: Value) {
		let plain = Bytes::from(format!("event: {kind}\ndata: {data}\n\n"));
		lock(&self.streams).retain_mut(|stream| {
			let frame = match &stream.key {
				None => plain.clone(),
				Some(key) => {
					stream.sent += 1;
					let event = json!({ "n": stream.sent, "type": kind, "data": data });
					let sealed = channel::seal(key, event.to_string().as_bytes(), &aad::event());
					Bytes::from(format!("event: secure\ndata: {}\n\n", STANDARD.encode(sealed)))
				}
			};
			// A full or closed stream is dropped; the browser reconnects.
			stream.tx.try_send(frame).is_ok()
		});
	}

	fn open_stream(&self, key: Option<Key>) -> Response {
		let (tx, rx) = mpsc::channel(512);
		let _ = tx.try_send(Bytes::from_static(b"retry: 3000\n\n"));
		lock(&self.streams).push(EventStream { tx, key, sent: 0 });
		let body = Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, std::convert::Infallible>));
		let mut res = Response::new(body);
		let headers = res.headers_mut();
		headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream; charset=utf-8"));
		headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
		headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
		res
	}

	// ------------------------------------------------------------ plumbing

	fn message_dto(&self, entry: &Entry, service: &ChatService) -> Value {
		let mut dto = json!({
			"ref": entry.reference,
			"chatMid": entry.chat_mid,
			"at": entry.at,
			"senderMid": entry.sender_mid,
			"sender": entry.sender,
			"body": entry.body,
			"contentType": entry.content_type,
			"mine": entry.mine,
			"edited": entry.edited,
			"media": entry.has_media(),
		});
		if let Some(id) = &entry.id {
			dto["id"] = json!(id);
		}
		if let Some(sticker) = &entry.sticker {
			dto["sticker"] = json!({ "id": sticker.id, "animated": sticker.animated });
		}
		if let Some(id) = &entry.reply_to_id {
			let mut reply = json!({ "id": id });
			if let Some(original) = service.entry_by_id(id) {
				let body = if original.body.chars().count() > QUOTE_LIMIT {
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

	fn session_key(&self, headers: &HeaderMap) -> Option<(String, Option<Key>, bool)> {
		let id = cookie(headers)?;
		let mut sessions = lock(&self.sessions);
		let session = sessions.get_mut(&id)?;
		session.last_used = Instant::now();
		Some((id, session.key, session.unlocked))
	}

	fn create_session(&self, key: Option<Key>) -> String {
		let id = random_id(32);
		let mut sessions = lock(&self.sessions);
		let unlocked = self.options.unlock.is_none();
		sessions.insert(
			id.clone(),
			Session { key, unlocked, replay: ReplayGuard::default(), last_used: Instant::now() },
		);
		while sessions.len() > MAX_SESSIONS {
			let oldest = sessions.iter().min_by_key(|(_, s)| s.last_used).map(|(id, _)| id.clone());
			let Some(oldest) = oldest else { break };
			sessions.remove(&oldest);
		}
		id
	}

	fn session_cookie(id: &str) -> String {
		format!("{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/")
	}

	fn bearer(&self, headers: &HeaderMap) -> bool {
		header_str(headers, "authorization")
			.and_then(|auth| auth.strip_prefix("Bearer "))
			.is_some_and(|token| safe_equal(token.trim(), &self.options.token))
	}

	/// Who may use the plain JSON API: without app encryption, any
	/// signed-in session or Bearer client; with it, nobody, since the
	/// token would have to travel over plain HTTP.
	fn plain_allowed(&self, headers: &HeaderMap, has_session: bool) -> bool {
		if self.options.unlock.is_some() || self.options.app_encryption {
			return false;
		}
		has_session || self.bearer(headers)
	}

	fn throttle(&self) -> HttpResult<()> {
		let mut failed = lock(&self.failed_logins);
		failed.retain(|at| at.elapsed() < Duration::from_secs(60));
		if failed.len() >= 10 {
			return Err(HttpError::new(429, "Too many failed sign-ins; wait a minute."));
		}
		Ok(())
	}

	fn failed(&self) {
		lock(&self.failed_logins).push(Instant::now());
	}

	fn entry(&self, raw: &str) -> HttpResult<Entry> {
		let svc = self.svc()?;
		raw.parse::<u64>()
			.ok()
			.and_then(|r| svc.entry(r))
			.ok_or_else(|| HttpError::new(404, format!("Message #{raw} is no longer available.")))
	}

	fn chat_mid(raw: &str) -> HttpResult<String> {
		decode_uri_component(raw)
			.filter(|mid| is_mid(mid))
			.ok_or_else(|| HttpError::new(400, "Invalid chat id."))
	}

	// ------------------------------------------------------------ routing

	async fn dispatch(self: &Arc<Self>, parts: &Parts, body: Body) -> HttpResult<Response> {
		let path = parts.uri.path();
		if !self.allowed_by_fetch_metadata(parts, path) || !Self::allowed_origin(parts) {
			return Err(HttpError::new(403, "Cross-site requests are not allowed."));
		}
		if !path.starts_with("/api/") {
			return self.serve_asset(parts, path);
		}
		if path == "/api/config" && parts.method == Method::GET {
			let unlock = if self.options.unlock.is_some() { "browser" } else { "none" };
			let encryption = if self.options.app_encryption { "app" } else { "none" };
			return Ok(write(ApiResult::json(
				200,
				json!({ "encryption": encryption, "tls": false, "unlock": unlock }),
			)));
		}
		if path.starts_with("/api/session") {
			let request = self.plain_request(parts, body, JSON_LIMIT).await?;
			return Ok(write(self.session_route(&parts.headers, request)?));
		}
		if path == "/api/rpc" {
			return self.rpc(parts, body).await;
		}
		let session = self.session_key(&parts.headers);
		if path == "/api/events" && parts.method == Method::GET {
			let unlocked = session.as_ref().is_some_and(|(_, _, unlocked)| *unlocked);
			if !unlocked && !self.plain_allowed(&parts.headers, session.is_some()) {
				return Err(HttpError::new(401, "Sign in first."));
			}
			return Ok(self.open_stream(session.and_then(|(_, key, _)| key)));
		}
		if !self.plain_allowed(&parts.headers, session.is_some()) {
			return Err(match session {
				Some(_) => HttpError::new(403, "This server only answers encrypted requests."),
				None => HttpError::new(401, "Sign in first."),
			});
		}
		let request = self.plain_request(parts, body, self.options.max_upload + JSON_LIMIT).await?;
		Ok(write(self.route(request).await?))
	}

	/// Fetch Metadata resource isolation: only same-origin requests, or
	/// direct navigations to the page. `same-site` is refused on purpose:
	/// every localhost port is the same site.
	fn allowed_by_fetch_metadata(&self, parts: &Parts, path: &str) -> bool {
		let site = header_str(&parts.headers, "sec-fetch-site");
		if matches!(site, None | Some("same-origin" | "none")) {
			return true;
		}
		let dest = header_str(&parts.headers, "sec-fetch-dest");
		header_str(&parts.headers, "sec-fetch-mode") == Some("navigate")
			&& parts.method == Method::GET
			&& !path.starts_with("/api/")
			&& !matches!(dest, Some("object" | "embed"))
	}

	/// State-changing requests from a browser must come from this origin.
	fn allowed_origin(parts: &Parts) -> bool {
		if parts.method == Method::GET || parts.method == Method::HEAD {
			return true;
		}
		let Some(origin) = header_str(&parts.headers, "origin") else { return true };
		let host = header_str(&parts.headers, "host").unwrap_or_default();
		origin == format!("http://{host}")
	}

	async fn plain_request(&self, parts: &Parts, body: Body, limit: usize) -> HttpResult<ApiRequest> {
		let declared = header_str(&parts.headers, "content-length").and_then(|v| v.parse::<usize>().ok());
		if declared.is_some_and(|len| len > limit) {
			return Err(HttpError::new(413, "Request body is too large."));
		}
		let body = axum::body::to_bytes(body, limit)
			.await
			.map_err(|_| HttpError::new(413, "Request body is too large."))?;
		let headers = parts
			.headers
			.iter()
			.filter_map(|(name, value)| Some((name.as_str().to_string(), value.to_str().ok()?.to_string())))
			.collect();
		Ok(ApiRequest {
			method: parts.method.clone(),
			path: parts.uri.path().to_string(),
			query: parts.uri.query().unwrap_or_default().to_string(),
			headers,
			body,
		})
	}

	fn serve_asset(&self, parts: &Parts, path: &str) -> HttpResult<Response> {
		let asset =
			self.assets.get(path).filter(|_| parts.method == Method::GET || parts.method == Method::HEAD);
		let asset = asset.ok_or_else(|| HttpError::new(404, "Not found."))?;
		let fresh = header_str(&parts.headers, "if-none-match") == Some(asset.etag.as_str());
		let body = if fresh || parts.method == Method::HEAD { Body::empty() } else { Body::from(asset.body) };
		let mut res = Response::new(body);
		*res.status_mut() = if fresh { StatusCode::NOT_MODIFIED } else { StatusCode::OK };
		let headers = res.headers_mut();
		headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
		headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
		headers.insert(header::ETAG, HeaderValue::from_str(&asset.etag).expect("etags are ASCII"));
		if asset.content_type.starts_with("text/html") {
			headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP));
		}
		Ok(res)
	}

	fn session_route(&self, headers: &HeaderMap, request: ApiRequest) -> HttpResult<ApiResult> {
		let method = &request.method;
		match (request.path.as_str(), method) {
			("/api/session", &Method::GET) => {
				let session = self.session_key(headers);
				let unlocked = session.as_ref().is_some_and(|(_, _, unlocked)| *unlocked);
				let ok = unlocked || self.plain_allowed(headers, session.is_some());
				Ok(ApiResult::status(if ok { 204 } else { 401 }))
			}
			("/api/session", &Method::DELETE) => {
				if let Some(id) = cookie(headers) {
					lock(&self.sessions).remove(&id);
				}
				Ok(ApiResult::status(204)
					.header("set-cookie", format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"))
					.header("clear-site-data", "\"cookies\", \"storage\""))
			}
			("/api/session", &Method::POST) => {
				// Sending the token itself is only allowed without app encryption.
				if self.options.app_encryption {
					return Err(HttpError::new(400, "This server signs in with the encrypted handshake."));
				}
				self.throttle()?;
				let body = request.json()?;
				if !body
					.get("token")
					.and_then(Value::as_str)
					.is_some_and(|t| safe_equal(t, &self.options.token))
				{
					self.failed();
					return Err(HttpError::new(401, "Wrong token."));
				}
				let id = self.create_session(None);
				Ok(ApiResult::status(204).header("set-cookie", Self::session_cookie(&id)))
			}
			("/api/session/handshake", &Method::POST) => {
				if !self.options.app_encryption {
					return Err(HttpError::new(404, "App encryption is off."));
				}
				self.throttle()?;
				let body = request.json()?;
				let client_key =
					body.get("clientKey").and_then(Value::as_str).and_then(|k| STANDARD.decode(k).ok());
				let client_key = client_key.ok_or_else(|| HttpError::new(400, "Missing clientKey."))?;
				let (server_key, key) = channel::derive_server_key(&client_key, &self.options.token)?;
				let mut handshakes = lock(&self.handshakes);
				handshakes.retain(|_, (_, expires)| *expires > Instant::now());
				if handshakes.len() >= MAX_PENDING_HANDSHAKES {
					return Err(HttpError::new(429, "Too many sign-ins in progress."));
				}
				let id = random_id(16);
				handshakes.insert(id.clone(), (key, Instant::now() + HANDSHAKE_TTL));
				Ok(ApiResult::json(
					200,
					json!({ "handshakeId": id, "serverKey": STANDARD.encode(server_key) }),
				))
			}
			("/api/session/confirm", &Method::POST) => {
				if !self.options.app_encryption {
					return Err(HttpError::new(404, "App encryption is off."));
				}
				self.throttle()?;
				let body = request.json()?;
				let id = body.get("handshakeId").and_then(Value::as_str).unwrap_or_default().to_string();
				let pending =
					lock(&self.handshakes).remove(&id).filter(|(_, expires)| *expires > Instant::now());
				let (key, _) =
					pending.ok_or_else(|| HttpError::new(400, "The sign-in expired; try again."))?;
				let proof = body.get("proof").and_then(Value::as_str).and_then(|p| STANDARD.decode(p).ok());
				if channel::open(&key, &proof.unwrap_or_default(), &aad::confirm_client(&id)).is_err() {
					// The browser derived another key: it does not know the token.
					self.failed();
					return Err(HttpError::new(401, "Wrong token."));
				}
				let session = self.create_session(Some(key));
				let proof = channel::seal(&key, b"server", &aad::confirm_server(&id));
				Ok(ApiResult::json(200, json!({ "proof": STANDARD.encode(proof) }))
					.header("set-cookie", Self::session_cookie(&session)))
			}
			_ => Err(HttpError::new(404, "Not found.")),
		}
	}

	/// The encrypted transport: one POST carries a sealed API request
	/// (method, path, headers and body) and gets a sealed response back.
	async fn rpc(self: &Arc<Self>, parts: &Parts, body: Body) -> HttpResult<Response> {
		if parts.method != Method::POST {
			return Err(HttpError::new(405, "Method not allowed."));
		}
		let session = self.session_key(&parts.headers);
		let Some((session_id, Some(key), _)) = session else {
			return Err(HttpError::new(401, "Sign in first."));
		};
		let sealed = axum::body::to_bytes(body, self.options.max_upload + JSON_LIMIT)
			.await
			.map_err(|_| HttpError::new(413, "Request body is too large."))?;
		let plain = channel::open(&key, &sealed, &aad::request())
			// Most likely a page holding the key of an older session.
			.map_err(|_| HttpError::new(401, "The encrypted session does not match; sign in again."))?;
		let (header, inner_body) = channel::decode_frame(&plain)?;
		let seq = {
			let mut sessions = lock(&self.sessions);
			let session =
				sessions.get_mut(&session_id).ok_or_else(|| HttpError::new(401, "Sign in first."))?;
			session.replay.accept(header.get("seq").unwrap_or(&Value::Null))
		};
		let seq = seq.ok_or_else(|| HttpError::new(409, "Replayed or stale request."))?;

		let method = header.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
		let target = header.get("path").and_then(Value::as_str).unwrap_or_default();
		let (path, query) = target.split_once('?').unwrap_or((target, ""));
		let headers: HashMap<String, String> = header
			.get("headers")
			.and_then(Value::as_object)
			.into_iter()
			.flatten()
			.filter_map(|(name, value)| {
				let name = name.to_ascii_lowercase();
				INNER_HEADERS.contains(&name.as_str()).then(|| Some((name, value.as_str()?.to_string())))?
			})
			.collect();
		let result = if !path.starts_with("/api/")
			|| path == "/api/rpc"
			|| path == "/api/events"
			|| path.starts_with("/api/session")
		{
			Err(HttpError::new(404, "Not found."))
		} else {
			match Method::from_bytes(method.as_bytes()) {
				Err(_) => Err(HttpError::new(405, "Method not allowed.")),
				Ok(method) => {
					let request = ApiRequest {
						method,
						path: path.to_string(),
						query: query.to_string(),
						headers,
						body: Bytes::copy_from_slice(inner_body),
					};
					let unlocked = lock(&self.sessions).get(&session_id).is_some_and(|s| s.unlocked);
					if path == "/api/unlock" {
						self.unlock(&session_id, request).await
					} else if !unlocked {
						Err(HttpError::new(423, "Enter the profile passphrase."))
					} else {
						self.route(request).await
					}
				}
			}
		};
		let result = result
			.unwrap_or_else(|e| ApiResult::json(e.status, json!({ "error": { "message": e.message } })));

		let mut inner_headers: Map<String, Value> =
			result.headers.iter().map(|(k, v)| ((*k).to_string(), Value::from(v.as_str()))).collect();
		let payload = match (result.bytes, result.json) {
			(Some(bytes), _) => bytes,
			(None, Some(json)) => {
				inner_headers.insert("Content-Type".into(), "application/json; charset=utf-8".into());
				json.to_string().into_bytes()
			}
			(None, None) => Vec::new(),
		};
		let frame = channel::encode_frame(
			&json!({ "seq": seq, "status": result.status, "headers": inner_headers }),
			&payload,
		);
		let mut res = Response::new(Body::from(channel::seal(&key, &frame, &aad::response(seq))));
		let headers = res.headers_mut();
		headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
		headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
		headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(API_CSP));
		Ok(res)
	}

	/// The passphrase, sent by one browser session through the sealed
	/// channel. Wrong guesses are limited across all sessions; each one
	/// also costs a scrypt run.
	async fn unlock(self: &Arc<Self>, session_id: &str, request: ApiRequest) -> HttpResult<ApiResult> {
		let unlock = self.options.unlock.clone().filter(|_| request.method == Method::POST);
		let unlock = unlock.ok_or_else(|| HttpError::new(404, "Not found."))?;
		{
			let mut failed = lock(&self.failed_unlocks);
			failed.retain(|at| at.elapsed() < UNLOCK_WINDOW);
			if failed.len() >= UNLOCK_FAILURES {
				return Err(HttpError::new(429, "Too many wrong passphrases; wait a few minutes."));
			}
		}
		let body = request.json()?;
		let passphrase = body.get("passphrase").and_then(Value::as_str).unwrap_or_default();
		if passphrase.is_empty() || passphrase.encode_utf16().count() > PASSPHRASE_LIMIT {
			return Err(HttpError::new(400, "Enter the profile passphrase."));
		}
		let service = match unlock(passphrase.to_string()).await {
			Ok(service) => service,
			Err(UnlockError::WrongPassphrase) => {
				lock(&self.failed_unlocks).push(Instant::now());
				return Err(HttpError::new(403, "Wrong profile passphrase."));
			}
			Err(UnlockError::Failed(reason)) => {
				return Err(HttpError::new(502, format!("Could not open the LINE session: {reason}")));
			}
		};
		let attach = {
			let mut current = self.service.write().unwrap_or_else(|e| e.into_inner());
			let first = current.is_none();
			if first {
				*current = Some(service.clone());
			}
			first
		};
		if attach {
			self.attach(service);
		}
		if let Some(session) = lock(&self.sessions).get_mut(session_id) {
			session.unlocked = true;
		}
		Ok(ApiResult::status(204))
	}

	async fn route(self: &Arc<Self>, request: ApiRequest) -> HttpResult<ApiResult> {
		let rest = request.path.strip_prefix("/api/").unwrap_or_default().to_string();
		let parts: Vec<&str> = rest.split('/').collect();
		if parts.len() > 3 {
			return Err(HttpError::new(404, "Not found."));
		}
		let resource = parts[0];
		let id = parts.get(1).copied().filter(|s| !s.is_empty());
		let action = parts.get(2).copied().filter(|s| !s.is_empty());
		let method = request.method.clone();

		match (resource, id, action, method) {
			("state", None, None, Method::GET) => {
				let svc = self.svc()?;
				let (mid, name) = svc.me();
				let conversations: Vec<Value> = svc.conversations().iter().map(conversation_dto).collect();
				Ok(ApiResult::json(
					200,
					json!({
						"version": self.options.version,
						"me": { "mid": mid, "displayName": name },
						"square": false,
						"reactions": service::REACTIONS,
						"maxUploadBytes": self.options.max_upload,
						"conversations": conversations,
					}),
				))
			}
			("chats", Some(id), Some("messages"), Method::GET) => {
				let mid = Self::chat_mid(id)?;
				Ok(ApiResult::json(200, self.chat_messages(&mid, request.has_query("refresh")).await?))
			}
			("chats", Some(id), Some("messages"), Method::POST) => {
				let mid = Self::chat_mid(id)?;
				self.send(&request, &mid).await
			}
			("chats", Some(id), Some("media"), Method::POST) => {
				let mid = Self::chat_mid(id)?;
				self.upload(&request, &mid).await
			}
			("chats", Some(id), Some("read"), Method::POST) => {
				let mid = Self::chat_mid(id)?;
				let svc = self.svc()?;
				svc.mark_read(&mid).await?;
				if let Some(conversation) = svc.conversation(&mid) {
					self.broadcast("conversation", conversation_dto(&conversation));
				}
				Ok(ApiResult::status(204))
			}
			// The MCP endpoint is not part of this server; the settings page
			// says so.
			("mcp", None, None, Method::GET) => {
				Ok(ApiResult::json(200, json!({ "available": false, "url": null, "connections": [] })))
			}
			("stickers", Some(id), None, Method::GET) => {
				self.sticker(id, request.has_query("animated")).await
			}
			("messages", Some(id), None, Method::DELETE) => {
				let entry = self.entry(id)?;
				if !entry.mine {
					return Err(HttpError::new(403, "Only your own messages can be unsent."));
				}
				self.svc()?.unsend(&entry).await?;
				self.broadcast("removed", json!({ "ref": entry.reference, "chatMid": entry.chat_mid }));
				Ok(ApiResult::status(204))
			}
			("messages", Some(id), Some("reactions"), Method::POST) => {
				let entry = self.entry(id)?;
				let body = request.json()?;
				let reaction = body.get("type").and_then(Value::as_str).and_then(service::reaction);
				let reaction = reaction.ok_or_else(|| HttpError::new(400, "Unknown reaction."))?;
				self.svc()?.react(&entry, reaction).await?;
				Ok(ApiResult::status(204))
			}
			("messages", Some(id), Some("media"), Method::GET) => {
				let entry = self.entry(id)?;
				self.media(&entry, request.has_query("download")).await
			}
			_ => Err(HttpError::new(404, "Not found.")),
		}
	}

	/// A chat and its messages, loading its history the first time (or on
	/// refresh).
	async fn chat_messages(&self, mid: &str, refresh: bool) -> HttpResult<Value> {
		let svc = self.svc()?;
		let conversation = svc.conversation_for(mid).await;
		if refresh || !lock(&self.loaded).contains(mid) {
			let gate = lock(&self.loading).entry(mid.to_string()).or_default().clone();
			let _loading = gate.lock().await;
			if refresh || !lock(&self.loaded).contains(mid) {
				svc.history(mid, self.options.history_size).await?;
				lock(&self.loaded).insert(mid.to_string());
			}
		}
		let conversation = svc.conversation(mid).unwrap_or(conversation);
		let messages: Vec<Value> = svc.messages(mid).iter().map(|e| self.message_dto(e, &svc)).collect();
		Ok(json!({ "conversation": conversation_dto(&conversation), "messages": messages }))
	}

	async fn send(&self, request: &ApiRequest, mid: &str) -> HttpResult<ApiResult> {
		let body = request.json()?;
		let text = body.get("text").and_then(Value::as_str).unwrap_or_default();
		if text.trim().is_empty() {
			return Err(HttpError::new(400, "Message text is empty."));
		}
		if text.encode_utf16().count() > TEXT_LIMIT {
			return Err(HttpError::new(400, "Message text is too long."));
		}
		let reply_to = match body.get("replyTo") {
			None | Some(Value::Null) => None,
			Some(raw) => {
				let raw = raw.as_str().map(String::from).unwrap_or_else(|| raw.to_string());
				let target = self.entry(&raw)?;
				match target.id {
					Some(id) if target.chat_mid == mid => Some(id),
					_ => return Err(HttpError::new(400, "That message cannot be replied to here.")),
				}
			}
		};
		let svc = self.svc()?;
		let entry = svc.send_text(mid, text, reply_to.as_deref()).await?;
		let message = self.message_dto(&entry, &svc);
		if let Some(conversation) = svc.conversation(mid) {
			// Other open tabs see the message too.
			let conversation = conversation_dto(&conversation);
			self.broadcast(
				"message",
				json!({ "message": message, "conversation": conversation, "edited": false }),
			);
		}
		Ok(ApiResult::json(201, json!({ "message": message })))
	}

	async fn upload(&self, request: &ApiRequest, mid: &str) -> HttpResult<ApiResult> {
		let mime =
			request.header("content-type").unwrap_or_default().split(';').next().unwrap_or_default().trim();
		let valid = mime.split_once('/').is_some_and(|(kind, sub)| {
			!kind.is_empty()
				&& kind.bytes().all(|b| b.is_ascii_alphabetic())
				&& !sub.is_empty()
				&& sub.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
		});
		if !valid {
			return Err(HttpError::new(415, "Send the file with its media type as Content-Type."));
		}
		let file_name = clean_filename(request.header("x-filename"));
		if request.body.len() > self.options.max_upload {
			return Err(HttpError::new(413, "Request body is too large."));
		}
		if request.body.is_empty() {
			return Err(HttpError::new(400, "The file is empty."));
		}
		let mime = mime.to_ascii_lowercase();
		let kind = self.svc()?.send_file(mid, request.body.to_vec(), &mime, &file_name).await?;
		Ok(ApiResult::json(201, json!({ "type": service::media_kind_name(kind), "filename": file_name })))
	}

	async fn media(&self, entry: &Entry, download: bool) -> HttpResult<ApiResult> {
		let (bytes, mime) = self.svc()?.media(entry).await?;
		let inline = !download && INLINE_MEDIA.contains(&mime.as_str());
		let name = entry.id.clone().unwrap_or_else(|| entry.reference.to_string());
		let file_name = format!("line-{name}.{}", service::extension(&mime));
		Ok(ApiResult { status: 200, bytes: Some(bytes), ..Default::default() }
			.header("Content-Type", if inline { mime.as_str() } else { "application/octet-stream" })
			.header(
				"Content-Disposition",
				format!("{}; filename=\"{file_name}\"", if inline { "inline" } else { "attachment" }),
			)
			// The bytes come from other LINE users: never let them run as a page.
			.header("Content-Security-Policy", "default-src 'none'; sandbox")
			.header("Cache-Control", "private, max-age=86400"))
	}

	/// Sticker images come from LINE's CDN through the backend, so the page
	/// keeps a self-only CSP and the browser never talks to LINE itself.
	/// An animated sticker falls back to its still image.
	async fn sticker(&self, id: &str, animated: bool) -> HttpResult<ApiResult> {
		if !(1..=15).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit()) {
			return Err(HttpError::new(400, "Invalid sticker id."));
		}
		let mut bytes = None;
		if animated {
			bytes = self.fetch_sticker(&sticker_url(id, true)).await;
		}
		if bytes.is_none() {
			bytes = self.fetch_sticker(&sticker_url(id, false)).await;
		}
		let bytes = bytes.ok_or_else(|| HttpError::new(404, "Sticker not available."))?;
		Ok(ApiResult { status: 200, bytes: Some(bytes.to_vec()), ..Default::default() }
			// The CDN serves PNG and APNG; label it ourselves.
			.header("Content-Type", "image/png")
			.header("Content-Security-Policy", "default-src 'none'; sandbox")
			.header("Cache-Control", "private, max-age=604800, immutable"))
	}

	/// One sticker image from the CDN, remembering recent ones. Failures
	/// are not remembered: a later request may succeed.
	async fn fetch_sticker(&self, url: &str) -> Option<Arc<Vec<u8>>> {
		{
			let mut cache = lock(&self.stickers);
			if let Some(i) = cache.iter().position(|(u, _)| u == url) {
				let hit = cache.remove(i);
				let bytes = hit.1.clone();
				cache.push(hit);
				return Some(bytes);
			}
		}
		let res = self.http.get(url).timeout(Duration::from_secs(10)).send().await.ok()?;
		let image = header_str(res.headers(), "content-type").is_none_or(|t| t.starts_with("image/"));
		if !res.status().is_success() || !image {
			return None;
		}
		let bytes = res.bytes().await.ok().filter(|b| b.len() <= STICKER_BYTES_LIMIT)?;
		let bytes = Arc::new(bytes.to_vec());
		let mut cache = lock(&self.stickers);
		cache.push((url.to_string(), bytes.clone()));
		if cache.len() > STICKER_CACHE_SIZE {
			cache.remove(0);
		}
		Some(bytes)
	}
}

/// LINE's public sticker CDN.
pub fn sticker_url(id: &str, animated: bool) -> String {
	let file = if animated { "sticker_animation.png" } else { "sticker.png" };
	format!("https://stickershop.line-scdn.net/stickershop/v1/sticker/{id}/android/{file}")
}

fn write(result: ApiResult) -> Response {
	let has_bytes = result.bytes.is_some();
	let (body, json) = match (result.bytes, result.json) {
		(Some(bytes), _) => (Body::from(bytes), false),
		(None, Some(json)) => (Body::from(json.to_string()), true),
		(None, None) => (Body::empty(), false),
	};
	let mut res = Response::new(body);
	*res.status_mut() = StatusCode::from_u16(result.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
	let headers = res.headers_mut();
	if !has_bytes {
		headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
		headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(API_CSP));
	}
	if json {
		headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
	}
	for (name, value) in result.headers {
		if let Ok(value) = HeaderValue::from_str(&value) {
			headers.insert(name, value);
		}
	}
	res
}

fn base_headers(headers: &mut HeaderMap) {
	headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
	headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
	headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
	headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
	headers.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
	headers
		.insert("permissions-policy", HeaderValue::from_static("camera=(), geolocation=(), microphone=()"));
	headers.insert(
		header::VARY,
		HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Cookie"),
	);
}

async fn handle(State(server): State<Arc<WebServer>>, request: Request) -> Response {
	let (parts, body) = request.into_parts();
	let mut res = match server.dispatch(&parts, body).await {
		Ok(res) => res,
		Err(e) => write(ApiResult::json(e.status, json!({ "error": { "message": e.message } }))),
	};
	base_headers(res.headers_mut());
	res
}

#[cfg(test)]
mod tests {
	use super::*;
	use p256::elliptic_curve::sec1::ToEncodedPoint;
	use tower::ServiceExt as _;

	const TOKEN: &str = "a-test-token-123456";

	fn options(unlock: Option<Unlocker>) -> Options {
		Options {
			token: TOKEN.into(),
			history_size: 50,
			app_encryption: true,
			max_upload: 1024 * 1024,
			heartbeat: Duration::from_secs(25),
			version: "test".into(),
			unlock,
			listen: false,
		}
	}

	fn service() -> Arc<ChatService> {
		Arc::new(ChatService::new(linejs::Client::new(linejs::Device::DesktopWin).unwrap()))
	}

	async fn call(router: &Router, request: axum::http::Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
		let res = router.clone().oneshot(request).await.unwrap();
		let status = res.status();
		let headers = res.headers().clone();
		let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec();
		(status, headers, body)
	}

	fn post_json(path: &str, body: Value, cookie: Option<&str>) -> axum::http::Request<Body> {
		let mut req = axum::http::Request::post(path).header("content-type", "application/json");
		if let Some(cookie) = cookie {
			req = req.header("cookie", cookie);
		}
		req.body(Body::from(body.to_string())).unwrap()
	}

	/// The browser half of the handshake, as secure.js does it.
	async fn sign_in(router: &Router, token: &str) -> Result<(Key, String), StatusCode> {
		let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
		let client_key = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
		let (status, _, body) = call(
			router,
			post_json("/api/session/handshake", json!({ "clientKey": STANDARD.encode(&client_key) }), None),
		)
		.await;
		assert_eq!(status, 200);
		let hello: Value = serde_json::from_slice(&body).unwrap();
		let server_key = STANDARD.decode(hello["serverKey"].as_str().unwrap()).unwrap();
		let id = hello["handshakeId"].as_str().unwrap().to_string();
		// The same derivation from the other side: ECDH is symmetric.
		let server = p256::PublicKey::from_sec1_bytes(&server_key).unwrap();
		let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), server.as_affine());
		let salt = Sha256::digest(format!("linejs-web/1 token:{token}"));
		let info = [&b"linejs-web/1 session"[..], &client_key, &server_key].concat();
		let mut key = [0u8; 32];
		hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes()).expand(&info, &mut key).unwrap();
		let proof = channel::seal(&key, b"client", &aad::confirm_client(&id));
		let (status, headers, body) = call(
			router,
			post_json(
				"/api/session/confirm",
				json!({ "handshakeId": id, "proof": STANDARD.encode(proof) }),
				None,
			),
		)
		.await;
		if status != 200 {
			return Err(status);
		}
		let reply: Value = serde_json::from_slice(&body).unwrap();
		let server_proof = STANDARD.decode(reply["proof"].as_str().unwrap()).unwrap();
		assert_eq!(channel::open(&key, &server_proof, &aad::confirm_server(&id)).unwrap(), b"server");
		let cookie = headers["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
		Ok((key, cookie))
	}

	async fn rpc(
		router: &Router,
		key: &Key,
		cookie: &str,
		seq: i64,
		method: &str,
		path: &str,
		json: Option<Value>,
	) -> (u16, Value) {
		let mut headers = json!({});
		let body = match json {
			Some(json) => {
				headers["content-type"] = "application/json".into();
				json.to_string().into_bytes()
			}
			None => Vec::new(),
		};
		let frame = channel::encode_frame(
			&json!({ "seq": seq, "method": method, "path": path, "headers": headers }),
			&body,
		);
		let sealed = channel::seal(key, &frame, &aad::request());
		let req =
			axum::http::Request::post("/api/rpc").header("cookie", cookie).body(Body::from(sealed)).unwrap();
		let (status, _, body) = call(router, req).await;
		if status != 200 {
			return (status.as_u16(), serde_json::from_slice(&body).unwrap_or(Value::Null));
		}
		let plain = channel::open(key, &body, &aad::response(seq)).unwrap();
		let (header, body) = channel::decode_frame(&plain).unwrap();
		assert_eq!(header["seq"], seq);
		(header["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null))
	}

	#[tokio::test]
	async fn serves_the_page_with_its_policy() {
		let router = WebServer::new(options(None), Some(service())).router();
		let (status, headers, body) =
			call(&router, axum::http::Request::get("/").body(Body::empty()).unwrap()).await;
		assert_eq!(status, 200);
		assert!(String::from_utf8_lossy(&body).contains("app.js"));
		assert!(headers["content-security-policy"].to_str().unwrap().contains("trusted-types"));
		assert_eq!(headers["x-frame-options"], "DENY");
		let etag = headers["etag"].clone();
		let again = axum::http::Request::get("/").header("if-none-match", etag).body(Body::empty()).unwrap();
		assert_eq!(call(&router, again).await.0, 304);
		let missing = axum::http::Request::get("/secret").body(Body::empty()).unwrap();
		assert_eq!(call(&router, missing).await.0, 404);

		let (_, _, body) =
			call(&router, axum::http::Request::get("/api/config").body(Body::empty()).unwrap()).await;
		let config: Value = serde_json::from_slice(&body).unwrap();
		assert_eq!(config, json!({ "encryption": "app", "tls": false, "unlock": "none" }));
	}

	#[tokio::test]
	async fn refuses_cross_site_requests() {
		let router = WebServer::new(options(None), Some(service())).router();
		let req = axum::http::Request::get("/api/config")
			.header("sec-fetch-site", "cross-site")
			.body(Body::empty())
			.unwrap();
		assert_eq!(call(&router, req).await.0, 403);
		let req = axum::http::Request::post("/api/session/handshake")
			.header("origin", "http://evil.example")
			.header("host", "127.0.0.1:8787")
			.body(Body::empty())
			.unwrap();
		assert_eq!(call(&router, req).await.0, 403);
	}

	#[tokio::test]
	async fn encrypted_api_after_the_handshake() {
		let router = WebServer::new(options(None), Some(service())).router();
		assert_eq!(sign_in(&router, "not-the-token-0000").await.unwrap_err(), 401);
		let (key, cookie) = sign_in(&router, TOKEN).await.unwrap();

		let (status, state) = rpc(&router, &key, &cookie, 1_000_001, "GET", "/api/state", None).await;
		assert_eq!(status, 200);
		assert_eq!(state["reactions"][0], "NICE");
		assert_eq!(state["conversations"], json!([]));
		// The same request again is refused.
		assert_eq!(rpc(&router, &key, &cookie, 1_000_001, "GET", "/api/state", None).await.0, 409);
		let (status, error) = rpc(
			&router,
			&key,
			&cookie,
			1_000_002,
			"POST",
			"/api/chats/x/messages",
			Some(json!({ "text": "hi" })),
		)
		.await;
		assert_eq!((status, error["error"]["message"].as_str()), (400, Some("Invalid chat id.")));
		assert_eq!(rpc(&router, &key, &cookie, 1_000_003, "GET", "/api/messages/7/media", None).await.0, 404);
		assert_eq!(rpc(&router, &key, &cookie, 1_000_004, "GET", "/api/session", None).await.0, 404);

		// The plain API is closed to this cookie.
		let plain =
			axum::http::Request::get("/api/state").header("cookie", &cookie).body(Body::empty()).unwrap();
		assert_eq!(call(&router, plain).await.0, 403);
		let session =
			axum::http::Request::get("/api/session").header("cookie", &cookie).body(Body::empty()).unwrap();
		assert_eq!(call(&router, session).await.0, 204);
	}

	#[tokio::test]
	async fn unlocks_with_the_passphrase() {
		let unlocker: Unlocker = Arc::new(|passphrase: String| {
			Box::pin(async move {
				if passphrase == "the right passphrase" {
					Ok(service())
				} else {
					Err(UnlockError::WrongPassphrase)
				}
			})
		});
		let router = WebServer::new(options(Some(unlocker)), None).router();
		let (key, cookie) = sign_in(&router, TOKEN).await.unwrap();
		assert_eq!(rpc(&router, &key, &cookie, 2_000_001, "GET", "/api/state", None).await.0, 423);
		let wrong = json!({ "passphrase": "guess" });
		assert_eq!(rpc(&router, &key, &cookie, 2_000_002, "POST", "/api/unlock", Some(wrong)).await.0, 403);
		let right = json!({ "passphrase": "the right passphrase" });
		assert_eq!(rpc(&router, &key, &cookie, 2_000_003, "POST", "/api/unlock", Some(right)).await.0, 204);
		assert_eq!(rpc(&router, &key, &cookie, 2_000_004, "GET", "/api/state", None).await.0, 200);

		// Another browser must send the passphrase too.
		let (key2, cookie2) = sign_in(&router, TOKEN).await.unwrap();
		assert_eq!(rpc(&router, &key2, &cookie2, 3_000_001, "GET", "/api/state", None).await.0, 423);
	}

	#[test]
	fn helpers() {
		assert!(is_mid("u0123456789abcdef0123456789abcdef"));
		assert!(!is_mid("x"));
		assert!(!is_mid("U123"));
		assert!(!is_mid("u12/3"));
		assert_eq!(decode_uri_component("a%20b%E4%B8%AD").as_deref(), Some("a b中"));
		assert_eq!(decode_uri_component("%E4%B8"), None);
		assert_eq!(decode_uri_component("%zz"), None);
		assert_eq!(clean_filename(Some("..%2F..%2Fetc%2Fpasswd")), "passwd");
		assert_eq!(clean_filename(Some("C:\\x\\%E8%B2%93.jpg")), "貓.jpg");
		assert_eq!(clean_filename(Some("%0A")), "file");
		assert_eq!(clean_filename(None), "file");
	}
}
