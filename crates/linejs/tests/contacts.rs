//! Friend and chat lists against a fake server.

mod common;

use common::{Response, Server, profile};
use linejs::thrift::{ThriftStruct, Value};
use linejs::types::{
	Chat, Contact, ContactEntry, GetAllChatMidsResponse, GetChatsResponse, GetContactV3Response,
	GetContactsV2Response, GetContactsV3Response, GetUserFriendIdsResponse, LN0_Z, Pb1_Z2, RichString,
	TargetProfileDetail, UserFriendDetail, getChats_args,
};
use linejs::{Friend, RELATION_PATH};

fn mids(prefix: &str, n: usize) -> Vec<String> {
	(0..n).map(|i| format!("{prefix}{i:03}")).collect()
}

fn friend_ids(ids: Vec<String>) -> Response {
	Response::ok(Value::Struct(
		GetUserFriendIdsResponse { user_friend_mids: Some(ids), next_user_page_token: None }.to_struct(),
	))
}

fn not_capable() -> Response {
	Response::exception(
		linejs::types::TalkException { reason: Some("API method not capable".into()), ..Default::default() }
			.to_struct(),
	)
}

#[tokio::test]
async fn lists_chats_in_batches_of_100() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Me")),
		"getAllChatMids" => Response::ok(Value::Struct(
			GetAllChatMidsResponse { member_chat_mids: Some(mids("c", 150)), invited_chat_mids: None }
				.to_struct(),
		)),
		"getChats" => {
			let args = getChats_args::from_struct(&req.call.body);
			let chats = args.request.unwrap().chat_mids.unwrap().into_iter().map(|mid| Chat {
				r#type: Some(Pb1_Z2::GROUP),
				chat_name: Some(format!("group {mid}")),
				chat_mid: Some(mid),
				..Default::default()
			});
			Response::ok(Value::Struct(GetChatsResponse { chats: Some(chats.collect()) }.to_struct()))
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = server.client();
	client.login_with_token("t").await.unwrap();
	let chats = client.fetch_joined_chats().await.unwrap();
	assert_eq!(chats.len(), 150);
	assert_eq!(chats[149].chat_name.as_deref(), Some("group c149"));
	assert_eq!(server.calls(), ["getProfile", "getAllChatMids", "getChats", "getChats"]);
}

#[tokio::test]
async fn lists_friends_by_their_nicknames() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Me")),
		"getUserFriendIds" => {
			assert_eq!(req.path, RELATION_PATH);
			friend_ids(vec!["u_a".into(), "u_b".into()])
		}
		"getContactsV3" => {
			let contact = |mid: &str, name: &str, nickname: Option<&str>| GetContactV3Response {
				target_user_mid: Some(mid.into()),
				target_profile_detail: Some(TargetProfileDetail {
					profile_name: Some(name.into()),
					status_message: Some(RichString { content: Some("hi".into()), ..Default::default() }),
					..Default::default()
				}),
				friend_detail: nickname.map(|n| LN0_Z {
					user: Some(UserFriendDetail { overridden_name: Some(n.into()), ..Default::default() }),
					..Default::default()
				}),
				..Default::default()
			};
			Response::ok(Value::Struct(
				GetContactsV3Response {
					responses: Some(vec![
						contact("u_a", "Alice", None),
						contact("u_b", "Robert", Some("Bob")),
					]),
				}
				.to_struct(),
			))
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = server.client();
	client.login_with_token("t").await.unwrap();
	let friends = client.fetch_friends().await.unwrap();
	assert_eq!(
		friends,
		[
			Friend { mid: "u_a".into(), display_name: "Alice".into(), status_message: Some("hi".into()) },
			Friend { mid: "u_b".into(), display_name: "Bob".into(), status_message: Some("hi".into()) },
		]
	);
}

#[tokio::test]
async fn falls_back_when_contacts_v3_is_not_capable() {
	let server = Server::start(|req| match req.call.name.as_str() {
		"getProfile" => Response::ok(profile("Me")),
		"getUserFriendIds" => friend_ids(mids("u", 120)),
		"getContactsV3" => not_capable(),
		"getContactsV2" => {
			let requested = req.call.body.get(1).and_then(Value::as_struct).and_then(|r| r.get(1)).unwrap();
			let entries = requested.as_items().unwrap().iter().map(|mid| {
				let mid = mid.as_str().unwrap().to_string();
				let contact = Contact { display_name: Some(format!("name {mid}")), ..Default::default() };
				(mid, ContactEntry { contact: Some(contact), ..Default::default() })
			});
			Response::ok(Value::Struct(
				GetContactsV2Response { contacts: Some(entries.collect()) }.to_struct(),
			))
		}
		other => panic!("unexpected {other}"),
	})
	.await;
	let client = server.client();
	client.login_with_token("t").await.unwrap();
	let friends = client.fetch_friends().await.unwrap();
	assert_eq!(friends.len(), 120);
	assert!(friends.iter().any(|f| f.display_name == "name u119"));
	assert_eq!(
		server.calls(),
		["getProfile", "getUserFriendIds", "getContactsV3", "getContactsV2", "getContactsV2"]
	);
}
