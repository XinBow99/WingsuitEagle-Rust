//! A local fake LEGY server speaking HTTP/1.1, shared by the end-to-end
//! tests.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use linejs::thrift::{Message, MessageType, Protocol, Struct, ThriftStruct, Value};
use linejs::types::Profile;
use linejs::{Client, Device, LegyMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
pub struct Request {
	pub method: String,
	pub path: String,
	pub headers: HashMap<String, String>,
	pub call: Message,
	/// The raw body; for media requests, the object.
	pub body: Vec<u8>,
}

pub struct Response {
	pub status: u16,
	pub headers: Vec<(&'static str, String)>,
	pub result: Struct,
	/// Sent instead of a Thrift reply.
	pub raw: Option<Vec<u8>>,
}

impl Response {
	pub fn ok(value: Value) -> Self {
		Self { status: 200, headers: Vec::new(), result: Struct::new().with(0, value), raw: None }
	}
	pub fn void() -> Self {
		Self { status: 200, headers: Vec::new(), result: Struct::new(), raw: None }
	}
	pub fn exception(e: Struct) -> Self {
		Self { status: 200, headers: Vec::new(), result: Struct::new().with(1, Value::Struct(e)), raw: None }
	}
	/// A bare HTTP status with a non-Thrift body.
	pub fn status(status: u16) -> Self {
		Self { status, headers: Vec::new(), result: Struct::new(), raw: Some(b"gone".to_vec()) }
	}
	/// A media server answer: an upload's object id, or a download.
	pub fn media(status: u16, object_id: Option<&str>, body: Vec<u8>) -> Self {
		let headers = object_id.map(|id| ("x-obs-oid", id.to_string())).into_iter().collect();
		Self { status, headers, result: Struct::new(), raw: Some(body) }
	}
}

/// The encrypted gateway. It answers 404, as LINE's does for some accounts;
/// its requests are logged as calls named `LEGY_PATH`.
pub const LEGY_PATH: &str = "/enc";

/// Requests to the media server (paths under `/r/`) are logged as calls
/// named this.
pub const OBS_CALL: &str = "obs";

type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

pub struct Server {
	pub url: String,
	log: Arc<Mutex<Vec<Request>>>,
}

impl Server {
	pub async fn start(handler: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let log = Arc::new(Mutex::new(Vec::new()));
		let handler: Handler = Arc::new(handler);
		let log2 = log.clone();
		tokio::spawn(async move {
			loop {
				let (sock, _) = listener.accept().await.unwrap();
				tokio::spawn(serve(sock, handler.clone(), log2.clone()));
			}
		});
		Self { url, log }
	}

	pub fn requests(&self) -> Vec<Request> {
		self.log.lock().unwrap().clone()
	}

	pub fn calls(&self) -> Vec<String> {
		self.requests().into_iter().map(|r| r.call.name).collect()
	}

	pub fn client(&self) -> Client {
		Client::builder(Device::DesktopWin)
			.endpoint(&self.url)
			.legy(LegyMode::Auto)
			.legy_endpoint(format!("{}{LEGY_PATH}", self.url))
			.obs_endpoint(&self.url)
			.build()
			.unwrap()
	}
}

pub fn profile(name: &str) -> Value {
	Value::Struct(
		Profile { mid: Some("u1".into()), display_name: Some(name.into()), ..Default::default() }.to_struct(),
	)
}
pub async fn serve(mut sock: TcpStream, handler: Handler, log: Arc<Mutex<Vec<Request>>>) {
	let mut buf = Vec::new();
	loop {
		// Read the head.
		let head_end = loop {
			if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
				break i + 4;
			}
			let mut chunk = [0u8; 4096];
			let n = sock.read(&mut chunk).await.unwrap_or(0);
			if n == 0 {
				return;
			}
			buf.extend_from_slice(&chunk[..n]);
		};
		let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
		let mut lines = head.split("\r\n");
		let mut request_line = lines.next().unwrap().split(' ');
		let method = request_line.next().unwrap().to_string();
		let path = request_line.next().unwrap().to_string();
		let headers: HashMap<String, String> = lines
			.filter_map(|l| l.split_once(": "))
			.map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
			.collect();
		let len: usize = headers.get("content-length").map_or(0, |v| v.parse().unwrap());
		while buf.len() < head_end + len {
			let mut chunk = [0u8; 4096];
			let n = sock.read(&mut chunk).await.unwrap();
			buf.extend_from_slice(&chunk[..n]);
		}
		let body: Vec<u8> = buf.drain(..head_end + len).skip(head_end).collect();
		if path == LEGY_PATH {
			let call = Message::call(LEGY_PATH, Struct::new());
			log.lock().unwrap().push(Request { method, path, headers, call, body });
			sock.write_all(b"HTTP/1.1 404 X\r\ncontent-length: 0\r\n\r\n").await.unwrap();
			continue;
		}
		let call = if path.starts_with("/r/") {
			Message::call(OBS_CALL, Struct::new())
		} else {
			Protocol::Compact.decode_message(&body).expect("client sent compact thrift")
		};
		let req = Request { method, path, headers, call, body };
		log.lock().unwrap().push(req.clone());

		let res = handler(&req);
		let reply = res.raw.unwrap_or_else(|| {
			Protocol::Compact.encode_message(&Message {
				name: req.call.name.clone(),
				message_type: MessageType::Reply,
				seq_id: 0,
				body: res.result,
			})
		});
		let mut out = format!(
			"HTTP/1.1 {} X\r\ncontent-type: application/x-thrift\r\ncontent-length: {}\r\n",
			res.status,
			reply.len()
		);
		for (k, v) in res.headers {
			out.push_str(&format!("{k}: {v}\r\n"));
		}
		out.push_str("\r\n");
		sock.write_all(out.as_bytes()).await.unwrap();
		sock.write_all(&reply).await.unwrap();
	}
}
