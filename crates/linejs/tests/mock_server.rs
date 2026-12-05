//! End-to-end tests of the request pipeline against a local fake LEGY
//! server.

mod common;

use std::sync::{Arc, Mutex};

use common::{Response, Server, profile};
use linejs::SendMessage;
use linejs::thrift::{ThriftStruct, Value};
use linejs::types::{ErrorCode, RefreshAccessTokenResponse, TalkException, refresh_args, sendMessage_args};

fn client(server: &Server) -> linejs::Client {
	server.client()
}

#[tokio::test]
async fn login_sends_linejs_headers() {
	let server = Server::start(|_| Response::ok(profile("Alice"))).await;
	let client = client(&server);
	let p = client.login_with_token("legacy-opaque-token").await.unwrap();
	assert_eq!(p.display_name.as_deref(), Some("Alice"));
	assert_eq!(client.profile().unwrap(), p);

	let reqs = server.requests();
	assert_eq!(reqs.len(), 1);
	let r = &reqs[0];
	assert_eq!(r.path, "/S4");
	assert_eq!(r.call.name, "getProfile");
	assert_eq!(r.headers["x-line-access"], "legacy-opaque-token");
	assert_eq!(r.headers["x-line-application"], "DESKTOPWIN\t9.7.0.3556\tWINDOWS\t10.0.0-NT-x64");
	assert_eq!(r.headers["user-agent"], "Line/9.7.0.3556");
	assert_eq!(r.headers["content-type"], "application/x-thrift");
	assert_eq!(r.headers["x-lhm"], "POST");
	assert_eq!(r.headers["x-lal"], "ja_JP");
}

#[tokio::test]
async fn follows_rotated_token() {
	let server = Server::start(|req| {
		let mut res = Response::ok(profile("Bob"));
		if req.headers["x-line-access"] == "old" {
			res.headers.push(("x-line-next-access", "rotated".into()));
		}
		res
	})
	.await;
	let client = client(&server);
	let seen = Arc::new(Mutex::new(Vec::new()));
	let seen2 = seen.clone();
	client.on_auth_token_update(move |t| seen2.lock().unwrap().push(t.to_string()));
	client.login_with_token("old").await.unwrap();
	assert_eq!(client.auth_token().as_deref(), Some("rotated"));
	assert_eq!(*seen.lock().unwrap(), ["old", "rotated"]);
	client.talk().get_profile().await.unwrap();
	assert_eq!(server.requests()[1].headers["x-line-access"], "rotated");
}

#[tokio::test]
async fn refreshes_v3_token_and_retries() {
	let server = Server::start(|req| match (req.path.as_str(), req.call.name.as_str()) {
		("/S4", "getProfile") if req.headers["x-line-access"] == "expired" => Response::exception(
			TalkException { code: Some(ErrorCode::MUST_REFRESH_V3_TOKEN), ..Default::default() }.to_struct(),
		),
		("/S4", "getProfile") => Response::ok(profile("Carol")),
		("/EXT/auth/tokenrefresh/v1", "refresh") => {
			let args = refresh_args::from_struct(&req.call.body);
			assert_eq!(args.request.unwrap().refresh_token.as_deref(), Some("refresh-1"));
			Response::ok(Value::Struct(
				RefreshAccessTokenResponse {
					access_token: Some("fresh".into()),
					refresh_token: Some("refresh-2".into()),
					token_issue_time_epoch_sec: Some(100),
					duration_until_refresh_in_sec: Some(50),
					..Default::default()
				}
				.to_struct(),
			))
		}
		other => panic!("unexpected call {other:?}"),
	})
	.await;
	let client = client(&server);
	client.storage().set("refreshToken", "refresh-1".into()).unwrap();
	let p = client.login_with_token("expired").await.unwrap();
	assert_eq!(p.display_name.as_deref(), Some("Carol"));
	assert_eq!(client.auth_token().as_deref(), Some("fresh"));
	assert_eq!(client.storage().get_string("refreshToken").unwrap().as_deref(), Some("refresh-2"));
	assert_eq!(client.storage().get("expire").unwrap(), Some(150.into()));
	let calls: Vec<_> = server.requests().iter().map(|r| r.call.name.clone()).collect();
	assert_eq!(calls, ["getProfile", "refresh", "getProfile"]);
}

#[tokio::test]
async fn send_message_uses_reqseq_and_reply_fields() {
	let server = Server::start(|req| {
		if req.call.name == "getProfile" {
			return Response::ok(profile("D"));
		}
		let args = sendMessage_args::from_struct(&req.call.body);
		Response::ok(Value::Struct(args.message.unwrap().to_struct()))
	})
	.await;
	let client = client(&server);
	client.login_with_token("t").await.unwrap();
	let talk = client.talk();
	let sent = talk.send_text("c1", "first").await.unwrap();
	assert_eq!(sent.text.as_deref(), Some("first"));
	talk.send_message(SendMessage::text("c1", "second").reply_to("42")).await.unwrap();

	let reqs = server.requests();
	let first = sendMessage_args::from_struct(&reqs[1].call.body);
	let second = sendMessage_args::from_struct(&reqs[2].call.body);
	assert_eq!((first.seq, second.seq), (Some(0), Some(1)));
	let m = second.message.unwrap();
	assert_eq!(m.related_message_id.as_deref(), Some("42"));
	assert_eq!(m.message_relation_type, Some(linejs::types::Pb1_EnumC13015h6::REPLY));
	// Persisted in linejs's format.
	assert_eq!(client.storage().get("reqseq").unwrap(), Some(r#"{"talk":2}"#.into()));
}

#[tokio::test]
async fn maps_exceptions_and_closed_client() {
	let server = Server::start(|_| {
		Response::exception(
			TalkException {
				code: Some(ErrorCode::NOT_AUTHORIZED_DEVICE),
				reason: Some("logged out".into()),
				..Default::default()
			}
			.to_struct(),
		)
	})
	.await;
	let client = client(&server);
	let err = client.login_with_token("t").await.unwrap_err();
	assert_eq!(err.code_name().as_deref(), Some("NOT_AUTHORIZED_DEVICE"));
	assert_eq!(err.to_string(), "getProfile(/S4) failed: NOT_AUTHORIZED_DEVICE (logged out)");
	// A revoked device loses its token.
	assert_eq!(client.auth_token(), None);

	client.close();
	assert!(matches!(client.talk().get_profile().await, Err(linejs::Error::ClientClosed)));
}

/// A JWT, which [`LegyMode::Auto`] sends through the encrypted gateway.
fn jwt() -> String {
	use base64::Engine as _;
	let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
	format!("{}.{}.sig", b64(r#"{"alg":"HS256"}"#), b64(r#"{"exp":4102444800}"#))
}

#[tokio::test]
async fn falls_back_to_plain_when_the_gateway_answers_404() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => {
			assert_eq!(req.path, "/S4");
			Response::ok(profile("Plain"))
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = client(&server);
	let p = client.login_with_token(&jwt()).await.unwrap();
	assert_eq!(p.display_name.as_deref(), Some("Plain"));
	client.talk().get_profile().await.unwrap();
	// The gateway is asked once; later calls go straight to the endpoint.
	assert_eq!(server.calls(), [common::LEGY_PATH, "getProfile", "getProfile"]);
}
