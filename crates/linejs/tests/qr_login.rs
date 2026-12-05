//! QR login end to end, against a fake server that also plays the phone.

mod common;

use std::sync::{Arc, Mutex};

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, KeyIvInit};
use common::{Response, Server, profile};
use linejs::thrift::{Protocol, Struct, TType, ThriftStruct, Value};
use linejs::types::{Pb1_C13097n4, TokenV3IssueResult};
use linejs::{Error, QrLoginEvent, QrLoginOptions};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// One account key generation: (keyId, private, public).
fn account_key(seed: u8) -> (i32, [u8; 32], [u8; 32]) {
	let private = [seed; 32];
	let public = *PublicKey::from(&StaticSecret::from(private)).as_bytes();
	(i32::from(seed), private, public)
}

/// What the phone sends: the key chain encrypted to the QR code's key.
fn e2ee_info(qr_url: &str, keys: &[(i32, [u8; 32], [u8; 32])], current: i32) -> String {
	let secret = qr_url.split("?secret=").nth(1).unwrap().split('&').next().unwrap();
	let secret = secret.replace("%2B", "+").replace("%2F", "/").replace("%3D", "=");
	let device: [u8; 32] = STANDARD.decode(secret).unwrap().try_into().unwrap();
	let phone = StaticSecret::from([42u8; 32]);
	let shared = phone.diffie_hellman(&PublicKey::from(device));
	let key = Sha256::new().chain_update(shared.as_bytes()).chain_update(b"Key").finalize();
	let iv_full = Sha256::new().chain_update(shared.as_bytes()).chain_update(b"IV").finalize();
	let iv: [u8; 16] = std::array::from_fn(|i| iv_full[i] ^ iv_full[16 + i]);

	let entries = keys
		.iter()
		.map(|(id, private, public)| {
			Value::Struct(
				Struct::new()
					.with(1, Value::I32(1))
					.with(2, Value::I32(*id))
					.with(4, Value::Binary(public.to_vec()))
					.with(5, Value::Binary(private.to_vec())),
			)
		})
		.collect();
	let chain = Protocol::Compact
		.encode_struct(&Struct::new().with(1, Value::List { elem: TType::Struct, items: entries }));
	let encrypted = cbc::Encryptor::<Aes256>::new(&key, &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(&chain);
	serde_json::json!({
		"encryptedKeyChain": STANDARD.encode(encrypted),
		"publicKey": STANDARD.encode(PublicKey::from(&phone).as_bytes()),
		"keyId": current.to_string(),
		"e2eeVersion": "1",
	})
	.to_string()
}

fn s(pairs: Vec<(i16, Value)>) -> Value {
	Value::Struct(pairs.into_iter().collect())
}

fn arg_str(req: &common::Request, outer: i16, inner: i16) -> Option<String> {
	req.call.body.get(outer)?.as_struct()?.get(inner)?.as_str().map(String::from)
}

#[tokio::test]
async fn v3_login_with_pin_and_key_handover() {
	let qr_url = Arc::new(Mutex::new(String::new()));
	let polls = Arc::new(Mutex::new(0));
	let keys = [account_key(7), account_key(9)];
	let (url2, polls2) = (qr_url.clone(), polls.clone());
	let server = Server::start(move |req| match req.call.name.as_str() {
		"createSession" => Response::ok(s(vec![(1, Value::string("SQR1"))])),
		"createQrCodeForSecure" => {
			assert_eq!(arg_str(req, 1, 1).as_deref(), Some("SQR1"));
			Response::ok(s(vec![
				(1, Value::string("https://line.me/R/au/lgn/sq/SQR1")),
				(2, Value::I32(3)),
				(3, Value::I32(1)),
				(4, Value::string("nonce-1")),
			]))
		}
		"checkQrCodeVerified" => {
			assert_eq!(req.path, "/acct/lp/lgn/sq/v1");
			assert_eq!(req.headers["x-line-access"], "SQR1");
			assert_eq!(req.headers["x-lst"], "1000");
			let mut n = polls2.lock().unwrap();
			*n += 1;
			// The first long poll expires before the user scans.
			if *n == 1 { Response::status(410) } else { Response::void() }
		}
		// No certificate stored yet, so the server wants a PIN.
		"verifyCertificate" => {
			assert_eq!(arg_str(req, 1, 2), None);
			Response::exception(Struct::new().with(1, Value::I32(20)))
		}
		"createPinCode" => Response::ok(s(vec![(1, Value::string("123456"))])),
		"checkPinCodeVerified" => Response::void(),
		"qrCodeLoginV2ForSecure" => {
			assert_eq!(arg_str(req, 1, 2).as_deref(), Some("linejs-v2"));
			assert_eq!(arg_str(req, 1, 3).as_deref(), Some("evex-device"));
			assert_eq!(arg_str(req, 1, 5).as_deref(), Some("nonce-1"));
			let token = TokenV3IssueResult {
				access_token: Some("access-v3".into()),
				refresh_token: Some("refresh-v3".into()),
				duration_until_refresh_in_sec: Some(100),
				token_issue_time_epoch_sec: Some(1000),
				..Default::default()
			};
			let meta = Value::Map {
				key: TType::String,
				value: TType::String,
				entries: vec![(
					Value::string("e2eeInfo"),
					Value::string(e2ee_info(&url2.lock().unwrap(), &keys, 9)),
				)],
			};
			Response::ok(s(vec![
				(1, Value::string("CERT-PEM")),
				(3, Value::Struct(token.to_struct())),
				(4, Value::string("u1")),
				(6, meta),
			]))
		}
		"getE2EEPublicKeys" => {
			assert_eq!(req.headers["x-line-access"], "access-v3");
			let registered =
				Pb1_C13097n4 { key_id: Some(9), key_data: Some(keys[1].2.to_vec()), ..Default::default() };
			Response::ok(Value::List {
				elem: TType::Struct,
				items: vec![Value::Struct(registered.to_struct())],
			})
		}
		"getProfile" => Response::ok(profile("Qr")),
		other => panic!("unexpected {other}"),
	})
	.await;

	let client = server.client();
	let mut events = Vec::new();
	let p = client
		.login_with_qr(|e| match e {
			QrLoginEvent::QrCode(url) => {
				*qr_url.lock().unwrap() = url.to_string();
				events.push(format!("qr {url}"));
			}
			QrLoginEvent::PinCode(pin) => events.push(format!("pin {pin}")),
		})
		.await
		.unwrap();

	assert_eq!(p.display_name.as_deref(), Some("Qr"));
	assert_eq!(events.len(), 2);
	assert!(events[0].starts_with("qr https://line.me/R/au/lgn/sq/SQR1?secret="), "{}", events[0]);
	assert!(events[0].ends_with("&e2eeVersion=1"));
	assert_eq!(events[1], "pin 123456");
	assert_eq!(
		server.calls(),
		[
			"createSession",
			"createQrCodeForSecure",
			"checkQrCodeVerified",
			"checkQrCodeVerified",
			"verifyCertificate",
			"createPinCode",
			"checkPinCodeVerified",
			"qrCodeLoginV2ForSecure",
			"getE2EEPublicKeys",
			"getProfile",
		]
	);

	let st = client.storage();
	assert_eq!(client.auth_token().as_deref(), Some("access-v3"));
	assert_eq!(st.get_string("refreshToken").unwrap().as_deref(), Some("refresh-v3"));
	assert_eq!(st.get("expire").unwrap(), Some(1100.into()));
	assert_eq!(st.get_string("qrCert").unwrap().as_deref(), Some("CERT-PEM"));
	for (id, private, _) in keys {
		let stored: serde_json::Value =
			serde_json::from_str(&st.get_string(&format!("e2eeKeys:{id}")).unwrap().unwrap()).unwrap();
		assert_eq!(stored["keyId"], id);
		assert_eq!(stored["privKey"], STANDARD.encode(private));
	}
}

#[tokio::test]
async fn v1_login_reuses_certificate() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"createSession" => Response::ok(s(vec![(1, Value::string("SQR2"))])),
		"createQrCode" => Response::ok(s(vec![(1, Value::string("https://line.me/R/au/q/SQR2"))])),
		"checkQrCodeVerified" => Response::void(),
		"verifyCertificate" => {
			assert_eq!(arg_str(req, 1, 2).as_deref(), Some("OLD-CERT"));
			Response::void()
		}
		"qrCodeLogin" => {
			assert_eq!(arg_str(req, 1, 2).as_deref(), Some("DESKTOPWIN"));
			Response::ok(s(vec![(1, Value::string("NEW-CERT")), (2, Value::string("v1-token"))]))
		}
		"getProfile" => Response::ok(profile("V1")),
		other => panic!("unexpected {other}"),
	})
	.await;

	let client = server.client();
	client.storage().set("qrCert", "OLD-CERT".into()).unwrap();
	let mut pins = 0;
	let options = QrLoginOptions { v3: Some(false), ..Default::default() };
	client
		.login_with_qr_options(&options, |e| {
			if matches!(e, QrLoginEvent::PinCode(_)) {
				pins += 1;
			}
		})
		.await
		.unwrap();
	assert_eq!(pins, 0);
	assert_eq!(client.auth_token().as_deref(), Some("v1-token"));
	assert_eq!(client.storage().get_string("qrCert").unwrap().as_deref(), Some("NEW-CERT"));
	assert_eq!(
		server.calls(),
		[
			"createSession",
			"createQrCode",
			"checkQrCodeVerified",
			"verifyCertificate",
			"qrCodeLogin",
			"getProfile"
		]
	);
}

#[tokio::test]
async fn gives_up_when_nobody_scans() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"createSession" => Response::ok(s(vec![(1, Value::string("SQR3"))])),
		"createQrCodeForSecure" => Response::ok(s(vec![
			(1, Value::string("https://line.me/R/au/lgn/sq/SQR3")),
			(2, Value::I32(2)),
			(3, Value::I32(1)),
		])),
		"checkQrCodeVerified" => Response::status(410),
		other => panic!("unexpected {other}"),
	})
	.await;
	let err = server.client().login_with_qr(|_| {}).await.unwrap_err();
	assert!(matches!(&err, Error::LoginTimeout(m) if m == "checkQrCodeVerified"), "{err}");
	assert_eq!(server.calls().iter().filter(|c| *c == "checkQrCodeVerified").count(), 2);
}

#[tokio::test]
async fn rejects_a_key_the_server_does_not_have() {
	let qr_url = Arc::new(Mutex::new(String::new()));
	let url2 = qr_url.clone();
	let server = Server::start(move |req| match req.call.name.as_str() {
		"createSession" => Response::ok(s(vec![(1, Value::string("S"))])),
		"createQrCodeForSecure" => {
			Response::ok(s(vec![(1, Value::string("https://x/S")), (3, Value::I32(1))]))
		}
		"checkQrCodeVerified" | "verifyCertificate" => Response::void(),
		"qrCodeLoginV2ForSecure" => {
			let token = TokenV3IssueResult { access_token: Some("a".into()), ..Default::default() };
			// The key chain arrives in field 10 here, as on older servers.
			Response::ok(s(vec![
				(3, Value::Struct(token.to_struct())),
				(10, Value::string(e2ee_info(&url2.lock().unwrap(), &[account_key(3)], 3))),
			]))
		}
		"getE2EEPublicKeys" => {
			let other = Pb1_C13097n4 { key_id: Some(3), key_data: Some(vec![0; 32]), ..Default::default() };
			Response::ok(Value::List { elem: TType::Struct, items: vec![Value::Struct(other.to_struct())] })
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let err = server
		.client()
		.login_with_qr(|e| {
			if let QrLoginEvent::QrCode(url) = e {
				*qr_url.lock().unwrap() = url.to_string();
			}
		})
		.await
		.unwrap_err();
	assert!(matches!(err, Error::E2EE(_)), "{err}");
}
