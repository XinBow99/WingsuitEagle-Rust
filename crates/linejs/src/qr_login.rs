//! QR code login, as linejs's `requestSQR` (v1) and `requestSQR2` (v3).
//!
//! 1. `createSession` gives a session id.
//! 2. `createQrCode(ForSecure)` gives the URL to show as a QR code. Scan it
//!    with the LINE app on the phone.
//! 3. `checkQrCodeVerified` long-polls until it is scanned.
//! 4. A stored certificate (`qrCert`) from an earlier login skips the PIN.
//!    Without one, `createPinCode` gives a PIN to enter on the phone and
//!    `checkPinCodeVerified` waits for it.
//! 5. `qrCodeLogin(V2ForSecure)` returns the token, a new certificate and
//!    the account's E2EE keys.

use std::time::Duration;

use linejs_thrift::{Protocol, Struct, ThriftType, Value};
use linejs_types::{Pb1_C13097n4, Profile, TokenV3IssueResult};

use crate::login_keys::{E2EEKeyPair, LoginE2EEInfo, SqrSecret};
use crate::request::SendOptions;
use crate::talk::TALK_PATH;
use crate::{Client, Error, Result};

const SQ_PATH: &str = "/acct/lgn/sq/v1";
const LONG_POLL_PATH: &str = "/acct/lp/lgn/sq/v1";
const PROTOCOL: Protocol = Protocol::Compact;

/// Something to show the user during QR login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrLoginEvent<'a> {
	/// Show this URL as a QR code and scan it with the LINE app.
	QrCode(&'a str),
	/// Enter this PIN on the phone.
	PinCode(&'a str),
}

#[derive(Debug, Clone)]
pub struct QrLoginOptions {
	/// Use the v3 (`ForSecure`, refreshable token) flow. Default: whether
	/// the device supports it.
	pub v3: Option<bool>,
	/// Shown in the phone's device list (v3 only).
	pub system_name: String,
	pub model_name: String,
}

impl Default for QrLoginOptions {
	fn default() -> Self {
		// linejs's defaults.
		Self { v3: None, system_name: "linejs-v2".into(), model_name: "evex-device".into() }
	}
}

/// Long-poll parameters from `createQrCodeForSecure`.
struct Polling {
	max_count: u32,
	interval: Duration,
}

impl Client {
	/// Logs in by QR code with the default options.
	///
	/// ```no_run
	/// # async fn f(client: linejs::Client) -> linejs::Result<()> {
	/// use linejs::QrLoginEvent;
	///
	/// let profile = client
	///     .login_with_qr(|event| match event {
	///         QrLoginEvent::QrCode(url) => println!("scan: {url}"),
	///         QrLoginEvent::PinCode(pin) => println!("enter on your phone: {pin}"),
	///     })
	///     .await?;
	/// # Ok(()) }
	/// ```
	pub async fn login_with_qr(&self, on_event: impl FnMut(QrLoginEvent<'_>)) -> Result<Profile> {
		self.login_with_qr_options(&QrLoginOptions::default(), on_event).await
	}

	pub async fn login_with_qr_options(
		&self,
		options: &QrLoginOptions,
		mut on_event: impl FnMut(QrLoginEvent<'_>),
	) -> Result<Profile> {
		let v3 = options.v3.unwrap_or_else(|| self.device().device.supports_v3());
		let session = self.qr_call(SQ_PATH, "createSession", Struct::new()).await?;
		let session = field_str(&session, 1).ok_or_else(|| missing("createSession", "session id"))?;
		let session_arg =
			|| Struct::new().with(1, Value::Struct(Struct::new().with(1, Value::string(&session))));

		let (url, polling, nonce) = if v3 {
			let res = self.qr_call(SQ_PATH, "createQrCodeForSecure", session_arg()).await?;
			// Generous fallbacks, as linejs: up to 6 minutes of polling.
			let polling = Polling {
				max_count: field_i32(&res, 2).map_or(12, |n| n.max(1) as u32),
				interval: Duration::from_secs(field_i32(&res, 3).map_or(30, |n| n.max(1) as u64)),
			};
			(field_str(&res, 1), polling, field_str(&res, 4).unwrap_or_default())
		} else {
			let res = self.qr_call(SQ_PATH, "createQrCode", session_arg()).await?;
			let polling = Polling { max_count: 1, interval: Duration::from_secs(30) };
			(field_str(&res, 1), polling, String::new())
		};
		let url = url.ok_or_else(|| missing("createQrCode", "url"))?;
		let secret = SqrSecret::new();
		on_event(QrLoginEvent::QrCode(&format!("{url}{}", secret.url_query())));

		self.long_poll("checkQrCodeVerified", &session, &polling).await?;

		let cert = self.storage().get_string("qrCert")?;
		let mut verify = Struct::new().with(1, Value::string(&session));
		if let Some(cert) = cert {
			verify.insert(2, Value::string(cert));
		}
		// A void reply accepts the certificate; a declared exception (no or
		// expired certificate) means the phone must confirm a PIN.
		let verified =
			self.qr_send(SQ_PATH, "verifyCertificate", Struct::new().with(1, Value::Struct(verify))).await;
		if let Err(e) = verified {
			if e.server().is_none() {
				return Err(e);
			}
			let res = self.qr_call(SQ_PATH, "createPinCode", session_arg()).await?;
			let pin = field_str(&res, 1).ok_or_else(|| missing("createPinCode", "PIN"))?;
			on_event(QrLoginEvent::PinCode(&pin));
			self.long_poll("checkPinCodeVerified", &session, &polling).await?;
		}

		let (cert, token, e2ee_info) = if v3 {
			let req = Struct::new()
				.with(1, Value::string(&session))
				.with(2, Value::string(&options.system_name))
				.with(3, Value::string(&options.model_name))
				.with(4, Value::Bool(true))
				.with(5, Value::string(&nonce));
			let res = self
				.qr_call(SQ_PATH, "qrCodeLoginV2ForSecure", Struct::new().with(1, Value::Struct(req)))
				.await?;
			let s = res.as_struct().ok_or_else(|| missing("qrCodeLoginV2ForSecure", "result"))?;
			let token = s
				.get(3)
				.and_then(TokenV3IssueResult::from_value)
				.ok_or_else(|| missing("qrCodeLoginV2ForSecure", "tokenV3IssueResult"))?;
			if let Some(refresh) = &token.refresh_token {
				self.storage().set("refreshToken", refresh.clone().into())?;
			}
			if let (Some(ttl), Some(issued)) =
				(token.duration_until_refresh_in_sec, token.token_issue_time_epoch_sec)
			{
				self.storage().set("expire", (ttl + issued).into())?;
			}
			// E2EE info was in field 10 on older servers, in metaData now.
			let meta_info = s.get(6).and_then(|meta| {
				meta.as_entries()?
					.iter()
					.find(|(k, _)| k.as_str() == Some("e2eeInfo"))
					.map(|(_, v)| v.clone())
			});
			let info = s.get(10).cloned().or(meta_info);
			let access =
				token.access_token.ok_or_else(|| missing("qrCodeLoginV2ForSecure", "access token"))?;
			(field_str(&res, 1), access, info)
		} else {
			let req = Struct::new()
				.with(1, Value::string(&session))
				.with(2, Value::string(self.device().device.as_str()))
				.with(3, Value::Bool(true));
			let res = self.qr_call(SQ_PATH, "qrCodeLogin", Struct::new().with(1, Value::Struct(req))).await?;
			let token = field_str(&res, 2).ok_or_else(|| missing("qrCodeLogin", "auth token"))?;
			let info = res.as_struct().and_then(|s| s.get(4)).cloned();
			(field_str(&res, 1), token, info)
		};

		if let Some(cert) = cert {
			self.storage().set("qrCert", cert.into())?;
		}
		let login_key = match e2ee_info.as_ref().and_then(LoginE2EEInfo::from_value) {
			Some(info) => {
				let (keys, current) = info.decrypt(&secret)?;
				for key in &keys {
					key.store(self.storage(), info.e2ee_version())?;
				}
				Some(keys[current].clone())
			}
			None => None,
		};

		self.set_auth_token(&token);
		if let Some(key) = &login_key {
			self.verify_login_key(key).await?;
		}
		self.ready().await
	}

	/// Checks the handed-over key against the one the server has on record.
	/// A missing or unreachable server key is not a mismatch.
	async fn verify_login_key(&self, key: &E2EEKeyPair) -> Result<()> {
		let Ok(Some(value)) =
			self.request(TALK_PATH, PROTOCOL, "getE2EEPublicKeys", Struct::new(), self.inner.timeout).await
		else {
			return Ok(());
		};
		let registered = Vec::<Pb1_C13097n4>::from_value(&value).unwrap_or_default();
		let server_key =
			registered.iter().find(|k| k.key_id == Some(key.key_id)).and_then(|k| k.key_data.as_deref());
		match server_key {
			Some(data) if data != key.public_key => Err(Error::E2EE(
				"the handed-over E2EE key does not match the key registered on the server".into(),
			)),
			_ => Ok(()),
		}
	}

	async fn qr_send(&self, path: &str, method: &str, args: Struct) -> Result<Option<Value>> {
		let opts = SendOptions { timeout: self.inner.timeout, access: None, headers: &[] };
		self.send_with(path, PROTOCOL, method, &args, &opts).await
	}

	async fn qr_call(&self, path: &str, method: &str, args: Struct) -> Result<Value> {
		self.qr_send(path, method, args).await?.ok_or_else(|| Error::EmptyResponse(method.to_string()))
	}

	/// Long-polls until the user acts on the phone. The server holds each
	/// request for `interval`; a timed-out poll means "not yet".
	async fn long_poll(&self, method: &str, session: &str, polling: &Polling) -> Result<()> {
		let interval_ms = polling.interval.as_millis().to_string();
		let headers = [("x-lst", interval_ms)];
		let args = Struct::new().with(1, Value::Struct(Struct::new().with(1, Value::string(session))));
		let opts = SendOptions {
			timeout: polling.interval + Duration::from_secs(5),
			access: Some(session),
			headers: &headers,
		};
		for attempt in 1..=polling.max_count {
			match self.send_with(LONG_POLL_PATH, PROTOCOL, method, &args, &opts).await {
				Ok(_) => return Ok(()),
				Err(e) if is_poll_timeout(&e) && attempt < polling.max_count => continue,
				Err(e) if is_poll_timeout(&e) => break,
				Err(e) => return Err(e),
			}
		}
		Err(Error::LoginTimeout(method.to_string()))
	}
}

fn is_poll_timeout(e: &Error) -> bool {
	match e {
		Error::Http(e) => e.is_timeout(),
		Error::InvalidResponse { status, .. } => matches!(status, 408 | 410),
		_ => false,
	}
}

fn field_str(v: &Value, id: i16) -> Option<String> {
	v.as_struct()?.get(id)?.as_str().map(String::from)
}

fn field_i32(v: &Value, id: i16) -> Option<i32> {
	v.as_struct()?.get(id)?.as_i32()
}

fn missing(method: &str, what: &str) -> Error {
	Error::EmptyResponse(format!("{method} ({what})"))
}
