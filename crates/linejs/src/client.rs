use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use linejs_thrift::{Protocol, Struct, ThriftStruct, ThriftType, Value};
use linejs_types::{ErrorCode, Profile, RefreshAccessTokenRequest, RefreshAccessTokenResponse, refresh_args};
use serde_json::Value as JsonValue;

use crate::auth_token::AuthTokenCredential;
use crate::device::{Device, DeviceDetails};
use crate::error::ServerException;
use crate::legy::{self, LegyCipher};
use crate::storage::{MemoryStorage, Storage};
use crate::{Error, Result};

pub const DEFAULT_ENDPOINT: &str = "legy.line-apps.com";
/// Where media (OBS objects) are uploaded and downloaded.
pub const DEFAULT_OBS_ENDPOINT: &str = "https://obs.line-apps.com";

/// When to send requests through the LEGY encrypted gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LegyMode {
	/// Never.
	Off,
	/// For Talk endpoints when the token is a modern (JWT, primary or auth
	/// key) token; legacy opaque tokens use the plain endpoint.
	#[default]
	Auto,
	/// For every authenticated request.
	Always,
}

type TokenListener = Arc<dyn Fn(&str) + Send + Sync>;

/// A LINE client. Cheap to clone; clones share one session.
#[derive(Clone)]
pub struct Client {
	pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
	pub(crate) http: reqwest::Client,
	pub(crate) device: DeviceDetails,
	pub(crate) application: String,
	pub(crate) user_agent: String,
	/// Scheme and host, such as `https://legy.line-apps.com`.
	pub(crate) base_url: String,
	pub(crate) legy: LegyMode,
	pub(crate) legy_endpoint: String,
	/// Scheme and host of the media server.
	pub(crate) obs_endpoint: String,
	pub(crate) cipher: LegyCipher,
	/// Set once the encrypted gateway answered 404 in [`LegyMode::Auto`].
	pub(crate) legy_unavailable: AtomicBool,
	pub(crate) storage: Arc<dyn Storage>,
	pub(crate) timeout: Duration,
	pub(crate) long_timeout: Duration,
	auth_token: RwLock<Option<String>>,
	profile: RwLock<Option<Profile>>,
	closed: AtomicBool,
	reqseq: tokio::sync::Mutex<Option<BTreeMap<String, i32>>>,
	refresh_lock: tokio::sync::Mutex<()>,
	token_listeners: RwLock<Vec<TokenListener>>,
}

pub struct ClientBuilder {
	device: Device,
	version: Option<String>,
	endpoint: String,
	legy: LegyMode,
	legy_endpoint: String,
	obs_endpoint: String,
	storage: Option<Arc<dyn Storage>>,
	timeout: Duration,
	long_timeout: Duration,
	http: Option<reqwest::Client>,
}

impl ClientBuilder {
	/// The app version to report instead of the device default.
	pub fn version(mut self, version: impl Into<String>) -> Self {
		self.version = Some(version.into());
		self
	}

	/// API host, such as `legy.line-apps.com` (the default). A full
	/// `http://` or `https://` URL is used as given.
	pub fn endpoint(mut self, host: impl Into<String>) -> Self {
		self.endpoint = host.into();
		self
	}

	pub fn legy(mut self, mode: LegyMode) -> Self {
		self.legy = mode;
		self
	}

	/// Encrypted gateway URL. Default: `https://gf.line.naver.jp/enc`.
	pub fn legy_endpoint(mut self, url: impl Into<String>) -> Self {
		self.legy_endpoint = url.into();
		self
	}

	/// The media server, by default [`DEFAULT_OBS_ENDPOINT`].
	pub fn obs_endpoint(mut self, url: impl Into<String>) -> Self {
		self.obs_endpoint = url.into().trim_end_matches('/').to_string();
		self
	}

	/// Where tokens and counters are kept. Default: in memory.
	pub fn storage(mut self, storage: impl Storage + 'static) -> Self {
		self.storage = Some(Arc::new(storage));
		self
	}

	/// Request timeout. Default: 30 s.
	pub fn timeout(mut self, timeout: Duration) -> Self {
		self.timeout = timeout;
		self
	}

	/// Timeout for long polls such as `sync`. Default: 180 s.
	pub fn long_timeout(mut self, timeout: Duration) -> Self {
		self.long_timeout = timeout;
		self
	}

	/// Use your own HTTP client, for a proxy for example.
	pub fn http_client(mut self, http: reqwest::Client) -> Self {
		self.http = Some(http);
		self
	}

	pub fn build(self) -> Result<Client> {
		let device = self.device.details(self.version.as_deref());
		let http = match self.http {
			Some(http) => http,
			None => reqwest::Client::builder().connect_timeout(self.timeout).build()?,
		};
		Ok(Client {
			inner: Arc::new(Inner {
				http,
				application: device.application(),
				user_agent: device.user_agent(),
				device,
				base_url: if self.endpoint.contains("://") {
					self.endpoint.trim_end_matches('/').to_string()
				} else {
					format!("https://{}", self.endpoint)
				},
				legy: self.legy,
				legy_endpoint: self.legy_endpoint,
				obs_endpoint: self.obs_endpoint,
				legy_unavailable: AtomicBool::new(false),
				cipher: LegyCipher::new(),
				storage: self.storage.unwrap_or_else(|| Arc::new(MemoryStorage::new())),
				timeout: self.timeout,
				long_timeout: self.long_timeout,
				auth_token: RwLock::new(None),
				profile: RwLock::new(None),
				closed: AtomicBool::new(false),
				reqseq: tokio::sync::Mutex::new(None),
				refresh_lock: tokio::sync::Mutex::new(()),
				token_listeners: RwLock::new(Vec::new()),
			}),
		})
	}
}

impl Client {
	pub fn builder(device: Device) -> ClientBuilder {
		ClientBuilder {
			device,
			version: None,
			endpoint: DEFAULT_ENDPOINT.to_string(),
			legy: LegyMode::Auto,
			legy_endpoint: legy::DEFAULT_ENDPOINT.to_string(),
			obs_endpoint: DEFAULT_OBS_ENDPOINT.to_string(),
			storage: None,
			timeout: Duration::from_secs(30),
			long_timeout: Duration::from_secs(180),
			http: None,
		}
	}

	/// A client with default settings.
	pub fn new(device: Device) -> Result<Self> {
		Self::builder(device).build()
	}

	pub fn device(&self) -> &DeviceDetails {
		&self.inner.device
	}

	pub fn storage(&self) -> &dyn Storage {
		&*self.inner.storage
	}

	/// Logs in with an auth token, then checks it by fetching the profile.
	///
	/// Accepts anything [`AuthTokenCredential::parse`] does: a bare token,
	/// an access/refresh JWT pair on two lines, or linejs's JSON form. A
	/// refresh token is stored so an expired v3 token renews itself.
	pub async fn login_with_token(&self, input: &str) -> Result<Profile> {
		self.login_with_credential(AuthTokenCredential::parse(input)?).await
	}

	pub async fn login_with_credential(&self, credential: AuthTokenCredential) -> Result<Profile> {
		if let Some(refresh) = &credential.refresh_token {
			self.inner.storage.set("refreshToken", refresh.clone().into())?;
		}
		if let Some(expire) = credential.expire {
			self.inner.storage.set("expire", expire.into())?;
		}
		self.set_auth_token(&credential.access_token);
		self.ready().await
	}

	/// Fetches and caches the profile, which also checks the token.
	pub async fn ready(&self) -> Result<Profile> {
		if self.auth_token().is_none() {
			return Err(Error::NotLoggedIn);
		}
		let profile = self.talk().get_profile().await?;
		*self.inner.profile.write().unwrap_or_else(|e| e.into_inner()) = Some(profile.clone());
		Ok(profile)
	}

	/// The profile fetched at login.
	pub fn profile(&self) -> Option<Profile> {
		self.inner.profile.read().unwrap_or_else(|e| e.into_inner()).clone()
	}

	pub fn auth_token(&self) -> Option<String> {
		self.inner.auth_token.read().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// Sets the token and tells [`Client::on_auth_token_update`] listeners.
	pub fn set_auth_token(&self, token: &str) {
		*self.inner.auth_token.write().unwrap_or_else(|e| e.into_inner()) = Some(token.to_string());
		let listeners = self.inner.token_listeners.read().unwrap_or_else(|e| e.into_inner()).clone();
		for listener in listeners {
			listener(token);
		}
	}

	/// Calls `f` whenever the access token changes: at login, when the server
	/// rotates it (`x-line-next-access`) and after a refresh. Persist it here
	/// to keep a session across restarts.
	pub fn on_auth_token_update(&self, f: impl Fn(&str) + Send + Sync + 'static) {
		self.inner.token_listeners.write().unwrap_or_else(|e| e.into_inner()).push(Arc::new(f));
	}

	/// Stops the client: later requests fail with [`Error::ClientClosed`].
	pub fn close(&self) {
		self.inner.closed.store(true, Ordering::SeqCst);
	}

	pub fn is_closed(&self) -> bool {
		self.inner.closed.load(Ordering::SeqCst)
	}

	/// Next request sequence number for `name`, persisted in storage under
	/// `reqseq` in linejs's format.
	pub async fn next_reqseq(&self, name: &str) -> Result<i32> {
		let mut guard = self.inner.reqseq.lock().await;
		if guard.is_none() {
			let stored = self.inner.storage.get("reqseq")?;
			let map = match stored {
				Some(JsonValue::String(s)) => serde_json::from_str(&s).unwrap_or_default(),
				Some(v @ JsonValue::Object(_)) => serde_json::from_value(v).unwrap_or_default(),
				_ => BTreeMap::new(),
			};
			*guard = Some(map);
		}
		let map = guard.as_mut().expect("initialised above");
		let seq = map.entry(name.to_string()).or_insert(0);
		let current = *seq;
		*seq += 1;
		self.inner.storage.set("reqseq", serde_json::to_string(&*map)?.into())?;
		Ok(current)
	}

	/// Calls a Thrift method and decodes its result.
	///
	/// This reaches any method in the schema, for example:
	///
	/// ```no_run
	/// # async fn f(client: linejs::Client) -> linejs::Result<()> {
	/// use linejs::thrift::Protocol;
	/// use linejs::types::{getAllContactIds_args, Pb1_V7};
	///
	/// let args = getAllContactIds_args { sync_reason: Some(Pb1_V7::INTERNAL) };
	/// let mids: Vec<String> = client.call("/S4", Protocol::Compact, "getAllContactIds", &args).await?;
	/// # Ok(()) }
	/// ```
	pub async fn call<R: ThriftType>(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: &impl ThriftStruct,
	) -> Result<R> {
		self.call_with_timeout(path, protocol, method, args, self.inner.timeout).await
	}

	pub async fn call_with_timeout<R: ThriftType>(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: &impl ThriftStruct,
		timeout: Duration,
	) -> Result<R> {
		let value = self.request(path, protocol, method, args.to_struct(), timeout).await?;
		let value = value.ok_or_else(|| Error::EmptyResponse(method.to_string()))?;
		R::from_value(&value).ok_or_else(|| Error::EmptyResponse(method.to_string()))
	}

	/// Calls a method that returns nothing.
	pub async fn call_void(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: &impl ThriftStruct,
	) -> Result<()> {
		self.request(path, protocol, method, args.to_struct(), self.inner.timeout).await?;
		Ok(())
	}

	/// The lowest level call: raw argument struct in, raw result field 0
	/// out (`None` for a void method).
	///
	/// A `MUST_REFRESH_V3_TOKEN` error is answered once by refreshing the
	/// token, when a refresh token is stored, and retrying.
	pub async fn request(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: Struct,
		timeout: Duration,
	) -> Result<Option<Value>> {
		let token_used = self.auth_token();
		let first = self.send(path, protocol, method, &args, timeout).await;
		let Err(Error::Server(err)) = first else {
			return first;
		};
		let code = match &err.exception {
			ServerException::Talk(e) => e.code,
			_ => None,
		};
		match code {
			Some(ErrorCode::MUST_REFRESH_V3_TOKEN)
				if self.inner.storage.get_string("refreshToken")?.is_some() =>
			{
				let _guard = self.inner.refresh_lock.lock().await;
				// Another request may have refreshed while this one waited.
				if self.auth_token() == token_used {
					self.refresh_locked().await?;
				}
				drop(_guard);
				self.send(path, protocol, method, &args, timeout).await
			}
			Some(ErrorCode::NOT_AUTHORIZED_DEVICE) => {
				// The token was revoked (logged out elsewhere).
				*self.inner.auth_token.write().unwrap_or_else(|e| e.into_inner()) = None;
				Err(Error::Server(err))
			}
			_ => Err(Error::Server(err)),
		}
	}

	/// Exchanges the stored refresh token for a new access token.
	pub async fn refresh_access_token(&self) -> Result<RefreshAccessTokenResponse> {
		let _guard = self.inner.refresh_lock.lock().await;
		self.refresh_locked().await
	}

	async fn refresh_locked(&self) -> Result<RefreshAccessTokenResponse> {
		let refresh_token = self
			.inner
			.storage
			.get_string("refreshToken")?
			.ok_or_else(|| Error::InvalidToken("no refresh token stored".into()))?;
		let args =
			refresh_args { request: Some(RefreshAccessTokenRequest { refresh_token: Some(refresh_token) }) };
		let value = self
			.send(
				"/EXT/auth/tokenrefresh/v1",
				Protocol::Compact,
				"refresh",
				&args.to_struct(),
				self.inner.timeout,
			)
			.await?
			.ok_or_else(|| Error::EmptyResponse("refresh".into()))?;
		let res = RefreshAccessTokenResponse::from_value(&value)
			.ok_or_else(|| Error::EmptyResponse("refresh".into()))?;
		let access = res.access_token.clone().ok_or_else(|| Error::EmptyResponse("refresh".into()))?;
		self.set_auth_token(&access);
		// The server may rotate the refresh token; the old one stops working.
		if let Some(refresh) = &res.refresh_token {
			self.inner.storage.set("refreshToken", refresh.clone().into())?;
		}
		if let (Some(issued), Some(ttl)) = (res.token_issue_time_epoch_sec, res.duration_until_refresh_in_sec)
		{
			self.inner.storage.set("expire", (issued + ttl).into())?;
		}
		Ok(res)
	}

	pub(crate) fn long_timeout(&self) -> Duration {
		self.inner.long_timeout
	}
}
