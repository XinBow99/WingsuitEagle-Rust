//! HTTP transport: plain LEGY requests and the encrypted gateway.

use std::sync::atomic::Ordering;
use std::time::Duration;

use linejs_thrift::{Message, MessageType, Protocol, Struct, Value};

use crate::auth_token::{resolve_line_access_token, should_use_legy_encrypted_access};
use crate::client::{Client, LegyMode};
use crate::error::ServerError;
use crate::legy;
use crate::{Error, Result};

const THRIFT: &str = "application/x-thrift";

/// Paths the encrypted gateway serves in [`LegyMode::Auto`].
const LEGY_TALK_PATHS: &[&str] =
	&["/S3", "/S4", "/V4", "/SYNC3", "/SYNC4", "/P4", "/P5", "/NP4", "/NP5", "/C5", "/CA5", "/ECA5"];

struct RawResponse {
	status: u16,
	next_access: Option<String>,
	body: Vec<u8>,
}

/// Per-call overrides.
pub(crate) struct SendOptions<'a> {
	pub(crate) timeout: Duration,
	/// Sent as `x-line-access` instead of the client's token. The QR login
	/// long polls authenticate with the session id this way.
	pub(crate) access: Option<&'a str>,
	/// Extra headers for the plain transport.
	pub(crate) headers: &'a [(&'static str, String)],
}

impl Client {
	/// One round trip: encode, send, decode, and map exceptions to errors.
	pub(crate) async fn send(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: &Struct,
		timeout: Duration,
	) -> Result<Option<Value>> {
		let opts = SendOptions { timeout, access: None, headers: &[] };
		self.send_with(path, protocol, method, args, &opts).await
	}

	pub(crate) async fn send_with(
		&self,
		path: &str,
		protocol: Protocol,
		method: &str,
		args: &Struct,
		opts: &SendOptions<'_>,
	) -> Result<Option<Value>> {
		if self.is_closed() {
			return Err(Error::ClientClosed);
		}
		let token = match opts.access {
			Some(access) => Some(access.to_string()),
			None => self.auth_token(),
		};
		let body = protocol.encode_message(&Message::call(method, args.clone()));
		let timeout = opts.timeout;
		let encrypted = if self.use_legy(path, token.as_deref()) {
			self.send_encrypted(path, token.as_deref(), &body, timeout).await?
		} else {
			None
		};
		let res = match encrypted {
			Some(res) => res,
			None => self.send_plain(path, token.as_deref(), body, timeout, opts.headers).await?,
		};
		// A rotated token only replaces the client's own token.
		if let (Some(next), None) = (&res.next_access, opts.access) {
			self.set_auth_token(next);
		}
		let msg = protocol.decode_message(&res.body).map_err(|source| Error::InvalidResponse {
			method: method.to_string(),
			status: res.status,
			len: res.body.len(),
			source,
		})?;
		interpret(method, path, msg)
	}

	fn use_legy(&self, path: &str, token: Option<&str>) -> bool {
		let Some(token) = token else { return false };
		match self.inner.legy {
			LegyMode::Off => false,
			LegyMode::Always => true,
			LegyMode::Auto => {
				!self.inner.legy_unavailable.load(Ordering::Relaxed)
					&& LEGY_TALK_PATHS.contains(&path)
					&& should_use_legy_encrypted_access(token)
			}
		}
	}

	async fn send_plain(
		&self,
		path: &str,
		token: Option<&str>,
		body: Vec<u8>,
		timeout: Duration,
		headers: &[(&'static str, String)],
	) -> Result<RawResponse> {
		let inner = &self.inner;
		let mut req = inner
			.http
			.post(format!("{}{}", inner.base_url, path))
			.timeout(timeout)
			.header("accept", THRIFT)
			.header("content-type", THRIFT)
			.header("user-agent", &inner.user_agent)
			.header("x-line-application", &inner.application)
			.header("x-lal", "ja_JP")
			.header("x-lpv", "1")
			.header("x-lhm", "POST");
		if let Some(token) = token {
			req = req.header("x-line-access", token);
		}
		for (name, value) in headers {
			req = req.header(*name, value);
		}
		let res = req.body(body).send().await?;
		let status = res.status().as_u16();
		let next_access = header(&res, "x-line-next-access");
		let body = res.bytes().await?.to_vec();
		Ok(RawResponse { status, next_access, body })
	}

	/// `None` when the gateway answered 404 in [`LegyMode::Auto`]: it does
	/// that for some accounts and devices that the plain endpoint serves, so
	/// the caller sends there, and so does every later request.
	async fn send_encrypted(
		&self,
		path: &str,
		token: Option<&str>,
		body: &[u8],
		timeout: Duration,
	) -> Result<Option<RawResponse>> {
		let inner = &self.inner;
		let line_token = token.map(resolve_line_access_token);
		let sealed = inner.cipher.seal(path, line_token.as_deref(), body);
		let res = inner
			.http
			.post(&inner.legy_endpoint)
			.timeout(timeout)
			.header("x-line-application", &inner.application)
			.header("x-le", legy::LE_HEADER)
			.header("x-lap", legy::LAP_HEADER)
			.header("x-lpv", "1")
			.header("x-lcs", inner.cipher.x_lcs()?)
			.header("user-agent", &inner.user_agent)
			.header("content-type", THRIFT)
			.header("x-lal", "ja_JP")
			.header("x-lhm", "POST")
			.header("accept", THRIFT)
			.body(sealed)
			.send()
			.await?;
		let outer_status = res.status().as_u16();
		if outer_status == 404 && inner.legy == LegyMode::Auto {
			inner.legy_unavailable.store(true, Ordering::Relaxed);
			return Ok(None);
		}
		let outer_next = header(&res, "x-line-next-access");
		let sealed = res.bytes().await?;
		if sealed.is_empty() {
			return Ok(Some(RawResponse { status: outer_status, next_access: outer_next, body: Vec::new() }));
		}
		let (headers, body) = inner.cipher.open(&sealed)?;
		// `x-lc` carries the status of the inner request.
		let status = headers
			.get("x-lc")
			.filter(|c| c.as_str() != "200")
			.and_then(|c| c.parse().ok())
			.unwrap_or(outer_status);
		let next_access = headers.get("x-line-next-access").cloned().or(outer_next);
		Ok(Some(RawResponse { status, next_access, body }))
	}
}

fn header(res: &reqwest::Response, name: &str) -> Option<String> {
	res.headers().get(name).and_then(|v| v.to_str().ok()).map(String::from)
}

/// Maps a reply to a result: field 0 is the return value; any other field
/// is a declared exception; no field at all is a void return. A result of
/// `false`, `0` or `""` is still a result.
pub(crate) fn interpret(method: &str, path: &str, msg: Message) -> Result<Option<Value>> {
	let mut body = msg.body;
	if msg.message_type == MessageType::Exception {
		return Err(Error::Application {
			method: method.to_string(),
			kind: body.get(2).and_then(Value::as_i32).unwrap_or(0),
			message: body.get(1).and_then(Value::as_str).unwrap_or_default().to_string(),
		});
	}
	if let Some(value) = body.remove(0) {
		return Ok(Some(value));
	}
	match body.iter().next() {
		Some((id, value)) => Err(Error::Server(Box::new(ServerError::new(method, path, id, value)))),
		None => Ok(None),
	}
}

#[cfg(test)]
mod tests {
	use linejs_thrift::ThriftStruct;
	use linejs_types::{ErrorCode, TalkException};

	use super::*;
	use crate::error::ServerException;

	fn reply(body: Struct) -> Message {
		Message { name: "m".into(), message_type: MessageType::Reply, seq_id: 0, body }
	}

	#[test]
	fn success_void_and_falsy() {
		assert_eq!(interpret("m", "/S4", reply(Struct::new())).unwrap(), None);
		let falsy = reply(Struct::new().with(0, Value::Bool(false)));
		assert_eq!(interpret("m", "/S4", falsy).unwrap(), Some(Value::Bool(false)));
	}

	#[test]
	fn talk_exception() {
		let e = TalkException {
			code: Some(ErrorCode::MUST_REFRESH_V3_TOKEN),
			reason: Some("expired".into()),
			..Default::default()
		};
		let err = interpret("getProfile", "/S4", reply(Struct::new().with(1, Value::Struct(e.to_struct()))))
			.unwrap_err();
		assert_eq!(err.code_name().as_deref(), Some("MUST_REFRESH_V3_TOKEN"));
		assert_eq!(err.to_string(), "getProfile(/S4) failed: MUST_REFRESH_V3_TOKEN (expired)");
		assert!(matches!(err.server().unwrap().exception, ServerException::Talk(_)));
	}

	#[test]
	fn application_exception() {
		let msg = Message {
			name: "m".into(),
			message_type: MessageType::Exception,
			seq_id: 0,
			body: Struct::new().with(1, Value::string("Invalid method name")).with(2, Value::I32(1)),
		};
		let err = interpret("m", "/S4", msg).unwrap_err();
		assert!(matches!(err, Error::Application { kind: 1, .. }), "{err}");
	}
}
