use std::fmt;

use linejs_thrift::{DecodeError, Struct, ThriftStruct};
use linejs_types::{ChannelException, LiffException, SquareException, TalkException};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// The client was closed or logged out.
	#[error("client is closed")]
	ClientClosed,
	/// A request needs an auth token and the client has none.
	#[error("not logged in")]
	NotLoggedIn,
	#[error("HTTP request failed: {0}")]
	Http(#[from] reqwest::Error),
	/// The response was not a Thrift message. The message names no headers or
	/// body bytes, since those can carry tokens.
	#[error("invalid response to {method}: status {status}, {len} bytes ({source})")]
	InvalidResponse {
		method: String,
		status: u16,
		len: usize,
		#[source]
		source: DecodeError,
	},
	/// The server answered a call with a Thrift application exception.
	#[error("{method} failed: application exception {kind}: {message}")]
	Application { method: String, kind: i32, message: String },
	/// The server answered with a declared exception (`TalkException`, ...).
	#[error(transparent)]
	Server(#[from] Box<ServerError>),
	/// The call succeeded but returned no value where one was expected.
	#[error("{0} returned no value")]
	EmptyResponse(String),
	#[error("invalid argument: {0}")]
	InvalidArgument(String),
	#[error("LEGY gateway: {0}")]
	Legy(String),
	#[error("invalid auth token: {0}")]
	InvalidToken(String),
	/// Login waited for the phone and gave up (`checkQrCodeVerified` or
	/// `checkPinCodeVerified`).
	#[error("login timed out waiting for {0}")]
	LoginTimeout(String),
	#[error("E2EE: {0}")]
	E2EE(String),
	/// A media upload or download failed. The message names no URLs: OBS
	/// error pages carry signed ones.
	#[error("media server: {0}")]
	Obs(String),
	#[error("storage: {0}")]
	Storage(#[from] std::io::Error),
	#[error("session file: {0}")]
	SecureStorage(#[from] crate::secure_storage::SecureStorageError),
	#[error(transparent)]
	Json(#[from] serde_json::Error),
}

impl Error {
	/// The declared exception, if the server sent one.
	pub fn server(&self) -> Option<&ServerError> {
		match self {
			Self::Server(e) => Some(e),
			_ => None,
		}
	}

	/// The exception's error code name, such as `"MUST_REFRESH_V3_TOKEN"`.
	pub fn code_name(&self) -> Option<String> {
		self.server().and_then(ServerError::code_name)
	}
}

/// A declared exception the server returned for a call.
#[derive(Debug, Clone)]
pub struct ServerError {
	pub method: String,
	pub path: String,
	pub exception: ServerException,
}

#[derive(Debug, Clone)]
pub enum ServerException {
	Talk(TalkException),
	Square(SquareException),
	Channel(ChannelException),
	Liff(LiffException),
	/// An exception of a type this client does not decode, with its field
	/// id in the result struct.
	Other {
		field: i16,
		value: Struct,
	},
}

impl ServerError {
	/// Decodes result field `field` by the exception type the endpoint uses,
	/// the way linejs's `EXCEPTION_TYPES` does.
	pub(crate) fn new(method: &str, path: &str, field: i16, value: &linejs_thrift::Value) -> Self {
		let exception = match (exception_type(path), value.as_struct()) {
			(Some(kind), Some(s)) if field == 1 => match kind {
				ExceptionType::Talk => ServerException::Talk(TalkException::from_struct(s)),
				ExceptionType::Square => ServerException::Square(SquareException::from_struct(s)),
				ExceptionType::Channel => ServerException::Channel(ChannelException::from_struct(s)),
				ExceptionType::Liff => ServerException::Liff(LiffException::from_struct(s)),
			},
			(_, s) => ServerException::Other {
				field,
				value: s.cloned().unwrap_or_else(|| Struct::new().with(0, value.clone())),
			},
		};
		Self { method: method.to_string(), path: path.to_string(), exception }
	}

	pub fn code_name(&self) -> Option<String> {
		match &self.exception {
			ServerException::Talk(e) => e.code.map(|c| c.to_string()),
			ServerException::Square(e) => e.error_code.map(|c| c.to_string()),
			ServerException::Channel(e) => e.code.map(|c| c.to_string()),
			ServerException::Liff(e) => e.code.map(|c| c.to_string()),
			ServerException::Other { value, .. } => value.get(1).map(ToString::to_string),
		}
	}

	pub fn reason(&self) -> Option<&str> {
		match &self.exception {
			ServerException::Talk(e) => e.reason.as_deref(),
			ServerException::Square(e) => e.reason.as_deref(),
			ServerException::Channel(e) => e.reason.as_deref(),
			ServerException::Liff(e) => e.message.as_deref(),
			ServerException::Other { value, .. } => value.get(2).and_then(|v| v.as_str()),
		}
	}
}

impl fmt::Display for ServerError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}({}) failed", self.method, self.path)?;
		if let Some(code) = self.code_name() {
			write!(f, ": {code}")?;
		}
		if let Some(reason) = self.reason() {
			write!(f, " ({reason})")?;
		}
		Ok(())
	}
}

impl std::error::Error for ServerError {}

#[derive(Debug, Clone, Copy)]
enum ExceptionType {
	Talk,
	Square,
	Channel,
	Liff,
}

fn exception_type(path: &str) -> Option<ExceptionType> {
	Some(match path {
		"/SQ1" | "/SQLV1" => ExceptionType::Square,
		"/CH3" | "/CH4" => ExceptionType::Channel,
		"/LIFF1" => ExceptionType::Liff,
		// Token refresh has its own exception type.
		"/EXT/auth/tokenrefresh/v1" => return None,
		// So do the QR login services (SecondaryQrCodeException).
		p if p.starts_with("/acct/") => return None,
		// linejs treats every other endpoint as a TalkException source.
		_ => ExceptionType::Talk,
	})
}
